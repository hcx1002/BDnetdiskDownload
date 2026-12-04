package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"fuck_baidunetdisk/internal/filetxn"
)

const (
	clientHost       = "pan.baidu.com"
	defaultSeconds   = 600
	maxRewriteBody   = 8 << 20
	guideFakeID      = "9000000001"
	guideFakeCount   = 10
	guideFakeEndTime = 1893456000
	hostsMarkerBegin = "# fuck_baidunetdisk begin"
	hostsMarkerEnd   = "# fuck_baidunetdisk end"
)

// Exit codes reported by the program.
const (
	ExitOK            = 0
	ExitFailure       = 1
	ExitIncomplete    = 2
	ExitRestartFailed = 3
)

var version = "dev"

// 发布用的产品名，界面与文件名统一引用这两个常量。
const (
	productName  = "BDnetdiskDownload"
	productTitle = productName + " · 百度网盘提速"
)

// restartClientFlag mirrors -restart-client. Off by default: the client's
// helper processes resist TerminateProcess, so the default takeover switches
// the system proxy instead of restarting anything.
var restartClientFlag bool

// skipCAFlag mirrors -skip-ca: skip the trust check and installation when the
// CA was already installed by other means.
var skipCAFlag bool

// autoStartFlag 仅用于窗口版自检：窗口显示后自动点一次“启动接管”。
var autoStartFlag bool

// debugBodies dumps membership response bodies to the log when FBD_DEBUG_BODY=1.
var debugBodies = os.Getenv("FBD_DEBUG_BODY") == "1"

// extraMITMHosts lists additional domains to intercept, from FBD_MITM_HOSTS
// (comma separated). Empty by default so the original scope is unchanged.
var extraMITMHosts = parseHostList(os.Getenv("FBD_MITM_HOSTS"))

func parseHostList(raw string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		host := strings.ToLower(strings.TrimSpace(part))
		if host != "" {
			out[host] = true
		}
	}
	return out
}

// isMITMHost reports whether a CONNECT target should be decrypted. Extra hosts
// are opt-in because some P2P endpoints pin certificates.
func isMITMHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == clientHost {
		return true
	}
	return extraMITMHosts[h]
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…(截断)"
}

// printReminder is the console prompt shown when the speed-up window ends.
func printReminder() {
	fmt.Println()
	fmt.Println("=============== 提速窗口已结束 ===============")
	fmt.Println(" 请在百度网盘里再点一次“使用提速券”。")
	fmt.Println(" 按钮会在几秒内重新出现，点完继续下载即可。")
	fmt.Println("=============================================")
	fmt.Println()
}

var errUserCancel = errors.New("用户取消")

var stdinReader = bufio.NewReader(os.Stdin)

var (
	logMu    sync.Mutex
	logFile  *os.File
	logOnce  sync.Once
	logMaxSz = int64(5 << 20)
)

// logFilePath returns the persistent log location. Console output is lost when
// the window closes, so every line is mirrored to disk for diagnosis.
func logFilePath() string {
	if base := os.Getenv("LOCALAPPDATA"); base != "" {
		return filepath.Join(base, "fuck_baidunetdisk", "run.log")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".fuck_baidunetdisk", "run.log")
	}
	return "run.log"
}

func openLogFile() *os.File {
	logOnce.Do(func() {
		path := logFilePath()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return
		}
		if fi, err := os.Stat(path); err == nil && fi.Size() > logMaxSz {
			os.Remove(path)
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return
		}
		logFile = f
	})
	return logFile
}

func logLine(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	logMu.Lock()
	defer logMu.Unlock()
	line := fmt.Sprintf("%s [网盘提速] %s\n", time.Now().Format("2006-01-02 15:04:05"), msg)
	fmt.Printf("%s [网盘提速] %s\n", time.Now().Format("15:04:05"), msg)
	if f := openLogFile(); f != nil {
		fmt.Fprint(f, line)
	}
	broadcastLog(line)
}

var (
	logRingMu sync.Mutex
	logRing   []string
	logSubsMu sync.Mutex
	logSubs   = map[chan string]struct{}{}
)

const logRingSize = 400

// broadcastLog feeds the built-in web UI: a bounded replay buffer plus live
// subscribers. It must never block the proxy path.
func broadcastLog(line string) {
	logRingMu.Lock()
	logRing = append(logRing, line)
	if len(logRing) > logRingSize {
		logRing = logRing[len(logRing)-logRingSize:]
	}
	logRingMu.Unlock()

	logSubsMu.Lock()
	for ch := range logSubs {
		select {
		case ch <- line:
		default:
		}
	}
	logSubsMu.Unlock()
}

func subscribeLogs() (chan string, func()) {
	ch := make(chan string, 256)
	logSubsMu.Lock()
	logSubs[ch] = struct{}{}
	logSubsMu.Unlock()
	return ch, func() {
		logSubsMu.Lock()
		delete(logSubs, ch)
		logSubsMu.Unlock()
	}
}

func snapshotLogs() []string {
	logRingMu.Lock()
	defer logRingMu.Unlock()
	out := make([]string, len(logRing))
	copy(out, logRing)
	return out
}

// RestoreError distinguishes "configuration still modified" from "configuration
// restored but the client failed to restart".
type RestoreError struct {
	ConfigErr  error
	RestartErr error
}

func (e *RestoreError) Error() string {
	switch {
	case e.ConfigErr != nil && e.RestartErr != nil:
		return fmt.Sprintf("配置恢复失败：%v；客户端重启失败：%v", e.ConfigErr, e.RestartErr)
	case e.ConfigErr != nil:
		return fmt.Sprintf("配置恢复失败：%v", e.ConfigErr)
	case e.RestartErr != nil:
		return fmt.Sprintf("配置已恢复，但客户端重启失败：%v", e.RestartErr)
	}
	return "恢复失败"
}

func (e *RestoreError) Unwrap() error {
	if e.ConfigErr != nil {
		return e.ConfigErr
	}
	return e.RestartErr
}

// ExitCodeFor maps an error to the documented process exit code.
func ExitCodeFor(err error) int {
	if err == nil {
		return ExitOK
	}
	var re *RestoreError
	if errors.As(err, &re) {
		if re.ConfigErr != nil {
			return ExitIncomplete
		}
		if re.RestartErr != nil {
			return ExitRestartFailed
		}
	}
	return ExitFailure
}

func promptSeconds() int {
	fmt.Printf("请输入提速时长（秒，默认 %d）：", defaultSeconds)
	line, _ := stdinReader.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return defaultSeconds
	}
	v, err := strconv.Atoi(line)
	if err != nil || v <= 0 {
		fmt.Println("输入无效，将使用默认值", defaultSeconds, "秒")
		return defaultSeconds
	}
	return v
}

func pause() {
	fmt.Print("按回车键退出...")
	stdinReader.ReadString('\n')
}

func ensureCAAt(path string) (*x509.Certificate, crypto.Signer, []byte, bool, error) {
	if data, err := os.ReadFile(path); err == nil {
		if cert, key, err := parseCA(data); err == nil {
			return cert, key, pemEncodeCert(cert.Raw), false, nil
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, false, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, nil, false, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "fuck_baidunetdisk Local CA", Organization: []string{"Futureppo"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, false, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, false, err
	}
	pemData := pemEncodeCA(der, key)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, nil, false, err
	}
	if err := filetxn.AtomicReplace(path, pemData, 0o600, -1, -1); err != nil {
		return nil, nil, nil, false, err
	}
	return cert, key, pemEncodeCert(der), true, nil
}

func pemEncodeCA(der []byte, key crypto.Signer) []byte {
	var buf bytes.Buffer
	pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	var keyDER []byte
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		keyDER, _ = x509.MarshalECPrivateKey(k)
		pem.Encode(&buf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	default:
		keyDER, _ = x509.MarshalPKCS8PrivateKey(k)
		pem.Encode(&buf, &pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	}
	return buf.Bytes()
}

func parseCA(data []byte) (*x509.Certificate, crypto.Signer, error) {
	var cert *x509.Certificate
	var key crypto.Signer
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		switch block.Type {
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(block.Bytes)
			if err == nil {
				cert = c
			}
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err == nil {
				if s, ok := k.(crypto.Signer); ok {
					key = s
				}
			}
		case "RSA PRIVATE KEY":
			k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
			if err == nil {
				key = k
			}
		case "EC PRIVATE KEY":
			k, err := x509.ParseECPrivateKey(block.Bytes)
			if err == nil {
				key = k
			}
		}
	}
	if cert == nil || key == nil {
		return nil, nil, errors.New("CA 证书文件无效")
	}
	return cert, key, nil
}

func pemEncodeCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func makeLeafCert(ca *x509.Certificate, caKey crypto.Signer) (tls.Certificate, error) {
	return makeLeafCertFor(ca, caKey, clientHost)
}

// makeLeafCertFor signs a leaf certificate for an arbitrary host, which is what
// lets the proxy intercept extra domains beyond pan.baidu.com.
func makeLeafCertFor(ca *x509.Certificate, caKey crypto.Signer, host string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pemEncodeCert(der)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}

func copyHeaders(dst, src http.Header) {
	hop := map[string]bool{
		"connection":          true,
		"keep-alive":          true,
		"proxy-authenticate":  true,
		"proxy-authorization": true,
		"te":                  true,
		"trailer":             true,
		"transfer-encoding":   true,
		"upgrade":             true,
		"proxy-connection":    true,
	}
	for key, values := range src {
		if hop[strings.ToLower(key)] {
			continue
		}
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

func rewriteTarget(req *http.Request) string {
	host := req.URL.Hostname()
	if host == "" {
		host = hostOnly(req.Host)
	}
	if !strings.EqualFold(host, clientHost) {
		return ""
	}
	q := req.URL.Query()
	switch req.URL.Path {
	case "/rest/2.0/membership/product":
		if q.Get("method") == "strategyguideconfig" && q.Get("sid") == "22" {
			return "guide"
		}
	case "/rest/2.0/membership/priviledge":
		switch {
		case q.Get("method") == "consume" && q.Get("type") == "1":
			return "consume"
		case q.Get("method") == "query" && (q.Get("type") == "16" || q.Get("type") == "30"):
			return "speedcfg"
		}
	case "/rest/2.0/membership/privilege":
		if q.Get("method") == "query" {
			return "speedcfg"
		}
	}
	return ""
}

// guideBaseSpeed is the download cap written into the speed configuration. The
// server hands out 307200 (300 KB/s) for non-VIP accounts and the client
// enforces it locally, so raising it lifts the throttle without touching the
// download channel itself.
const guideBaseSpeed = 104857600 // 100 MiB/s

// rewriteSpeedConfig raises base_speed / speed_percent anywhere in a response.
// It walks the whole document because the same fields appear at different
// nesting levels across the type=16 / type=28 / type=30 endpoints.
func rewriteSpeedConfig(body []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return body
	}
	changed := false
	var walk func(v any)
	walk = func(v any) {
		switch node := v.(type) {
		case map[string]any:
			if _, ok := node["base_speed"]; ok {
				node["base_speed"] = json.Number(strconv.Itoa(guideBaseSpeed))
				changed = true
			}
			if _, ok := node["speed_percent"]; ok {
				node["speed_percent"] = json.Number("100")
				changed = true
			}
			for _, sub := range node {
				walk(sub)
			}
		case []any:
			for _, sub := range node {
				walk(sub)
			}
		}
	}
	walk(root)
	if !changed {
		return body
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		return body
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}

func rewriteGuide(body []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		return body
	}
	if ec, ok := root["error_code"].(json.Number); ok && ec.String() != "0" {
		return body
	}
	cfg, ok := root["config"].(map[string]any)
	if !ok {
		cfg = map[string]any{}
		root["config"] = cfg
	}
	pi, ok := cfg["priviledge_info"].(map[string]any)
	if !ok {
		pi = map[string]any{}
		cfg["priviledge_info"] = pi
	}
	pl, ok := pi["priviledge_list"].(map[string]any)
	if !ok {
		pl = map[string]any{}
		pi["priviledge_list"] = pl
	}
	// 8.x renders one row per record and ignores the "count" field, so the
	// list itself has to carry the desired number of vouchers.
	vouchers := make([]any, 0, guideFakeCount)
	for i := 0; i < guideFakeCount; i++ {
		id := fmt.Sprintf("%s%02d", guideFakeID, i)
		vouchers = append(vouchers, map[string]any{
			"id":               id,
			"object_id":        id,
			"object_type":      1,
			"object_name":      "极速下载券",
			"object_endtime":   guideFakeEndTime,
			"object_starttime": 1796000000,
			"status":           0,
			"count":            1,
		})
	}
	pl["not_consume_priviledge_list"] = vouchers
	pi["priviledge_num"] = guideFakeCount
	pi["priviledge_recent"] = []any{}

	// The server switches this config to a purchase-oriented layout ("畅享极速
	// 下载特权…剩余x") once the account has no vouchers left. Leaving those
	// fields alone makes the client render the text list instead of the voucher
	// rows, so the layout fields are forced back to the voucher view.
	cfg["content"] = "极速下载券"
	cfg["sub_content"] = fmt.Sprintf("你有%d个极速下载券待使用", guideFakeCount)
	cfg["content_list"] = []any{}
	cfg["show_content_list"] = false
	cfg["bottom_text"] = ""

	tray, ok := cfg["tray_sub_tip"].(map[string]any)
	if !ok {
		tray = map[string]any{}
		cfg["tray_sub_tip"] = tray
	}
	tray["priviledge_sub_tip"] = map[string]any{
		"content":     fmt.Sprintf("你有%d个极速下载券待使用", guideFakeCount),
		"content_ext": fmt.Sprintf("你有%d个<em>极速下载券</em>待使用（<em>2030-01-01 00:00之前有效</em>）", guideFakeCount),
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		return body
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}

func consumeBody(duration int64) []byte {
	token := make([]byte, 32)
	rand.Read(token)
	now := time.Now().Unix()
	reqID, _ := rand.Int(rand.Reader, big.NewInt(9_000_000_000_000_000_000))
	obj := map[string]any{
		"error_code":  0,
		"errno":       0,
		"error_msg":   "",
		"newno":       "",
		"request_id":  json.Number(reqID.String()),
		"server_time": now,
		"sub_code":    0,
		"speed_ret": map[string]any{
			"timestamp": now,
			"duration":  int(duration),
			"token":     hex.EncodeToString(token),
		},
	}
	data, _ := json.Marshal(obj)
	return data
}

func writeProxyError(conn net.Conn, status int, err error) {
	if err == nil {
		err = errors.New("未知错误")
	}
	body := fmt.Sprintf("代理错误：%v", err)
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
}

// hostsBlockRange locates the single begin/end marker pair among lines.
func hostsBlockRange(lines []string) (begin, end int, found bool, err error) {
	begin, end = -1, -1
	for i, line := range lines {
		switch strings.TrimSpace(line) {
		case hostsMarkerBegin:
			if begin >= 0 {
				return -1, -1, false, errors.New("hosts 中存在重复的 begin 标记")
			}
			begin = i
		case hostsMarkerEnd:
			if end >= 0 {
				return -1, -1, false, errors.New("hosts 中存在重复的 end 标记")
			}
			end = i
		}
	}
	if begin < 0 && end < 0 {
		return -1, -1, false, nil
	}
	if begin < 0 || end < 0 {
		return -1, -1, false, errors.New("hosts 中 begin/end 标记不配对")
	}
	if begin > end {
		return -1, -1, false, errors.New("hosts 中 begin/end 标记顺序错误")
	}
	return begin, end, true, nil
}

// stripHostsBlock removes this tool's marker block from text. When the markers
// are damaged it returns an error and the original text untouched.
func stripHostsBlock(text string) (string, bool, error) {
	lines := strings.Split(text, "\n")
	begin, end, found, err := hostsBlockRange(lines)
	if err != nil {
		return text, false, err
	}
	if !found {
		return text, false, nil
	}
	out := make([]string, 0, len(lines))
	out = append(out, lines[:begin]...)
	out = append(out, lines[end+1:]...)
	return strings.Join(out, "\n"), true, nil
}

// buildHostsContent prepends this tool's block, replacing any existing block.
func buildHostsContent(current string) (string, error) {
	rest, _, err := stripHostsBlock(current)
	if err != nil {
		return "", err
	}
	rest = strings.TrimRight(rest, "\n")
	var b strings.Builder
	b.WriteString(hostsMarkerBegin)
	b.WriteString("\n127.0.0.1 ")
	b.WriteString(clientHost)
	b.WriteString("\n::1 ")
	b.WriteString(clientHost)
	b.WriteString("\n")
	b.WriteString(hostsMarkerEnd)
	b.WriteString("\n")
	if rest != "" {
		b.WriteString("\n")
		b.WriteString(rest)
		b.WriteString("\n")
	} else {
		b.WriteString("\n")
	}
	return b.String(), nil
}
