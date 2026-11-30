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

规则按域名或目标 IP 分流，适用于客户端只取得主机名或 IP 的连接，无需 HTTPS 解密。

## 转换与更新

转换校验官方订阅的格式和校验和。域名锚点按主机标签边界匹配，使用 \`DOMAIN-SUFFIX\`。可安全表达的主机通配符使用 \`DOMAIN-WILDCARD\`。明确匹配单个 IPv4 或 IPv6 地址时，使用带 \`no-resolve\` 的 \`IP-CIDR\` 或 \`IP-CIDR6\`。原生通配的覆盖范围可能比上游窄。上游 URL 关键词可能匹配协议或路径，转换器会跳过它们，也会跳过依赖协议、端口、路径或正则的正向规则。

遇到例外时，转换器只保留可以确认安全的匹配范围。如果例外只可能命中子域，父域可用 \`DOMAIN\` 精确匹配。通配规则或主机与例外冲突时会舍弃。无法判断其主机范围的例外按可能匹配任意主机处理。空结果无法通过发布校验，订阅会继续提供上一版。

每行是一条原生规则。结果固定排序、去重，并移除已被更宽的安全规则覆盖的条目。匹配语义见 [GFWList 上游语法说明](https://github.com/gfwlist/gfwlist/wiki/Syntax)。

GitHub Actions 每小时第 23 分钟尝试更新，也支持在 Actions 页面手动运行。每次先测试、再获取并构建，校验通过且 GFWList.list 内容变化才提交到 main。请求、构建或校验失败时继续提供上一版。每月通过 GitHub 自带的接口续期定时工作流，避免公开仓库因长期无活动停用定时更新。

## 许可证

GFWList.list 是官方 GFWList 的转换版本，原始规则与版权归 GFWList 项目及其贡献者所有。规则及转换代码按 GNU LGPL 2.1 发布，许可证全文见 [COPYING.txt](COPYING.txt)。上游源文件与本仓库的转换代码可用于重新生成规则。
