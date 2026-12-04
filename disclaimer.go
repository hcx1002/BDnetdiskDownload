package main

import (
	"fmt"
	"strings"
)

func printDisclaimer() {
	fmt.Println("==================== 免责声明 / 使用须知 ====================")
	fmt.Println("本工具通过本地代理、HTTPS 中间人证书和响应重写实现，")
	fmt.Println("会修改证书信任区、客户端代理或系统 hosts，监听本地端口，")
	fmt.Println("并结束/重启百度网盘进程。使用前请完整阅读以下内容：")
	fmt.Println()
	fmt.Println("1. 非官方性质：本项目为个人开源项目，与百度公司及百度网盘官方")
	fmt.Println("   无任何关联，不代表、也未获得其授权、认可或支持。")
	fmt.Println("2. 使用目的：本项目采用 PolyForm Noncommercial 1.0.0 许可，")
	fmt.Println("   仅供个人学习、研究与技术交流使用，严禁商业用途、二次售卖、")
	fmt.Println("   代下载、非法牟利或任何违反法律法规的用途。")
	fmt.Println("3. 服务条款风险：使用本工具可能违反百度网盘的用户协议、服务条款")
	fmt.Println("   或运营规则，可能导致限速、功能受限、会员权益异常、账号被警告")
	fmt.Println("   或封禁等后果。")
	fmt.Println("4. 数据与账号风险：代理和证书中间人机制存在被滥用或配置错误的风险，")
	fmt.Println("   可能造成下载中断、文件损坏、数据丢失、隐私泄露或账号信息暴露。")
	fmt.Println("   请勿在不受信任的网络或设备上使用，并自行做好数据备份。")
	fmt.Println("5. 系统与设备风险：程序需要安装本地 CA 证书、修改 hosts 或代理配置、")
	fmt.Println("   监听本地端口并结束/重启客户端进程，可能与安全软件、防火墙、")
	fmt.Println("   其他代理或既有证书环境冲突，造成网络异常或系统不稳定。")
	fmt.Println("6. 合规与法律责任：请在所在国家或地区法律允许的范围内使用。")
	fmt.Println("   因使用或无法使用本工具产生的任何直接或间接后果、纠纷或法律责任，")
	fmt.Println("   均由使用者自行承担，作者不承担任何责任。")
	fmt.Println("7. 无担保：本工具按“现状”提供，不保证可用性、稳定性、安全性或适用性，")
	fmt.Println("   不提供任何明示或暗示的担保，也不承诺修复问题或持续更新。")
	fmt.Println("8. 责任限制：在适用法律允许的最大范围内，作者及贡献者不对因使用本")
	fmt.Println("   工具导致的账号损失、数据丢失、设备损坏、收益损失或其他任何损失负责。")
	fmt.Println("9. 使用即同意：继续使用即表示你已理解并自愿承担上述全部风险；")
	fmt.Println("   如不同意，请立即停止使用并删除本工具。")
	fmt.Println("============================================================")
}

func requireConsent() bool {
	fmt.Print("输入“同意”或 yes 并回车以继续，其他输入将退出：")
	line, err := stdinReader.ReadString('\n')
	if err != nil && line == "" {
		return false
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "同意" || answer == "y" || answer == "yes"
}
