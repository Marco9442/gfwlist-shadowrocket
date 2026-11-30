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

规则使用 URL-REGEX，处理 Shadowrocket 提供给规则引擎的 HTTP(S) URL。路径匹配和包含路径的例外需要客户端看得到路径。HTTPS 路径通常只有在客户端解密该流量时才可见。仅有主机、IP 或端口信息的连接以及非 HTTP(S) 流量由配置中的其他规则处理。

## 转换与更新

转换先校验官方订阅的格式及校验和，再将域名锚点、URL 锚点、通配符与支持的正则写为 URL 匹配。例外直接从每条输出规则的匹配范围中扣除，由配置中的后续规则决定其去向。无法安全转换的普通规则静默跳过。无法界定的例外会使本次构建停止发布，以免输出扩大匹配范围。结果去重、排序，并将多条匹配合并到每行，方便稳定复现。

GitHub Actions 每小时第 23 分钟尝试更新，也支持在 Actions 页面手动运行。每次先测试、再获取并构建，校验通过且 GFWList.list 内容变化才提交到 main。请求、构建或校验失败时继续提供上一版。每月通过 GitHub 自带的接口续期定时工作流，避免公开仓库因长期无活动停用定时更新。

## 许可证

GFWList.list 是官方 GFWList 的转换版本，原始规则与版权归 GFWList 项目及其贡献者所有。规则及转换代码按 GNU LGPL 2.1 发布，许可证全文见 [COPYING.txt](COPYING.txt)。上游源文件与本仓库的转换代码可用于重新生成规则。
