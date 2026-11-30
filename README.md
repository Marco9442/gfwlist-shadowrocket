# GFWList for Shadowrocket

将官方 GFWList 转换为 Shadowrocket 可订阅的 RULE-SET。唯一规则来源为 [gfwlist/gfwlist 的官方订阅](https://github.com/gfwlist/gfwlist/blob/master/gfwlist.txt)。

## 在 Shadowrocket 中使用

在当前配置的「规则」中添加一条 RULE-SET，将地址设为下行的订阅地址，策略选择你已有的代理策略。把它放在兜底规则之前并保存，然后将全局路由设为「配置」。

~~~text
https://raw.githubusercontent.com/Marco9442/gfwlist-shadowrocket/main/GFWList.list
~~~

也可在配置的 [Rule] 段添加下列一行，将 PROXY 替换为所用的节点或策略组名。

~~~ini
RULE-SET,https://raw.githubusercontent.com/Marco9442/gfwlist-shadowrocket/main/GFWList.list,PROXY
~~~

普通域名通过原生域名规则分流，只需客户端取得主机名。带协议或路径条件的规则使用 \`URL-REGEX\`。路径匹配需要客户端取得完整 URL，HTTPS 路径通常只有在客户端解密该流量时才可见。请使用支持远程 RULE-SET 内逻辑规则的 Shadowrocket 版本。

## 转换与更新

转换先校验官方订阅的格式和校验和。域名锚点按上游语法说明匹配主机标签，通配符也限定在主机内。普通域名使用 \`DOMAIN-SUFFIX\`，适用的通配符和裸 IP 分别使用 \`DOMAIN-WILDCARD\` 和 \`IP-CIDR\`。部分带协议的前缀规则收窄为完整主机。保留协议、路径或 URL 关键词条件的规则，以及可安全转换的上游正则，使用 \`URL-REGEX\`。原生通配符可覆盖的范围可能比上游窄，例如通配符固定前缀前还有子域标签时。

域名例外只作用于范围可能重叠的正向规则，可以用 \`AND\` 和 \`NOT\` 排除。只允许父域时可用 \`DOMAIN\`。涉及路径或正则的例外由相关的 URL 规则排除。例外命中后的去向由配置中的后续规则决定。每行保留一条正向规则，输出去重并按固定顺序排列。无法安全转换的普通规则静默跳过。无法界定的例外会阻止本次发布，以保留上一版。

匹配语义见 [GFWList 上游语法说明](https://github.com/gfwlist/gfwlist/wiki/Syntax)。

GitHub Actions 每小时第 23 分钟尝试更新，也支持在 Actions 页面手动运行。每次先测试、再获取并构建，校验通过且 GFWList.list 内容变化才提交到 main。请求、构建或校验失败时继续提供上一版。每月通过 GitHub 自带的接口续期定时工作流，避免公开仓库因长期无活动停用定时更新。

## 许可证

GFWList.list 是官方 GFWList 的转换版本，原始规则与版权归 GFWList 项目及其贡献者所有。规则及转换代码按 GNU LGPL 2.1 发布，许可证全文见 [COPYING.txt](COPYING.txt)。上游源文件与本仓库的转换代码可用于重新生成规则。
