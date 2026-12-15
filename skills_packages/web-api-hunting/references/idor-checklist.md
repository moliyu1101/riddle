# A/B 双角色与跨租户越权核验清单

1. 使用 `session_login` 分别固化 `user_a` 与 `user_b` 会话。
2. 定位含业务对象主键（`order_id`、`doc_id`、`org_id`、`uid`）的读写接口。
3. 调用 `diff_http_responses` 对比原角色、平行角色与匿名态响应字段差异，确认返回真实他方私有数据后取证。
