# BDnetdiskDownload

> 本仓库是 [Futureppo/fuck_baidunetdisk](https://github.com/Futureppo/fuck_baidunetdisk) 的 fork，
> **仅用于复现客户端 bug 与本地兼容性测试**。不分发、不运营、不提供任何形式的服务。

---

## 这是什么

上游项目通过本地 MITM 改写百度网盘客户端的会员特权接口，用来观察客户端在「加速券」场景下的行为。

本 fork 在原作者代码基础上只做了一件事：**把 8.x 客户端上遇到的问题复现出来并记录结论**。具体包括：

1. **证书信任检查的结构体布局 bug**
   `trust_windows.go` 里 `CERT_CONTEXT` 少写了一个字段，导致 `cbCertEncoded` 读到 `dwCertEncodingType`
   （`0x00010001` = 65537），指纹比对永远失败，且 `unsafe.Slice` 会越界读 64 KB。
   上游已在 `c59c0f0` 修复，本 fork 独立复现了同一问题并补了回归测试 `TestCertContextLayout`
   （以 `syscall.CertContext` 为权威参考）。

2. **8.x 客户端的进程匹配失效**
   8.x 把网络栈放在 `<安装目录>\module\BrowserEngine\`，上游用「精确目录相等」匹配进程，只能匹配到外壳进程，
   10 个持有旧代理配置的 helper 进程存活。改为按安装根目录前缀匹配后，匹配数从 1 变为 11。

3. **8.x 无法强杀进程**
   helper 进程对 `TerminateProcess` 有自我保护，默认路径改为切换 WinINET 系统代理接管，不再强杀。

这些改动只回答「能不能复现、行为是否符合预期」，**不是可用性增强，也不是加速能力的改进**。

---

## 原作者

| 项 | 内容 |
| --- | --- |
| 项目 | https://github.com/Futureppo/fuck_baidunetdisk |
| 作者 | **Futureppo** |
| 许可证 | [PolyForm Noncommercial 1.0.0](LICENSE)（禁止商业用途） |

**本仓库的核心实现全部来自原作者。** 本 fork 不含独立原创的加速能力，仅在上述三个问题上做了复现、修复与记录。
所有功劳归 Futureppo；本 fork 引入的问题由本仓库自行承担。

---

## 编译

需要 Go 1.26+，Windows 目标：

```bash
go build -ldflags "-s -w" -o fuck_baidunetdisk.exe .
go build -ldflags "-s -w -H=windowsgui" -o fuck_baidunetdisk-gui.exe .
```

验证：

```bash
go build ./...
go vet ./...
go test ./...
```

---

## 测试记录

8.x 客户端（实测 8.10.5.101）的抓包数据、额度实测与边界验证见
[docs/测试记录.md](docs/测试记录.md)。

其中一条结论对理解本项目很关键：

> 下载数据面由客户端独立内核直连 CDN，**不经过系统代理**。MITM 只能影响控制面（`pan.baidu.com`），
> 无法观察或改写下载票据。因此这类工具的效果上限由客户端自身的加速决策决定，与代理层改写无关。

---

## 免责

本项目仅供**个人学习、安全研究与兼容性测试**使用。

- 请勿用于商业用途（PolyForm Noncommercial 1.0.0 明确禁止）。
- 请勿用于违反服务条款、侵害他人权益或违反当地法律法规的场景。
- 程序会安装本地 CA 证书、修改代理或 hosts、监听本地端口、结束客户端进程，属于高权限操作，
  可能触发安全软件告警。请自行评估风险。
- 使用即表示已阅读并同意 [LICENSE](LICENSE) 与上游仓库的完整免责声明。

如果你需要的是能实际使用的版本，请前往原作者仓库：
**https://github.com/Futureppo/fuck_baidunetdisk**
