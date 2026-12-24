# typesmuggle — 设计说明

## 判定边界

- A mapping is only dangerous when it is reshaped into a file-shaped type by its serialized shape.
- Non-HTTP schemes (s3/gs/file) are escalated because the model provider resolves them with application credentials.
- force_download=allow-local is tracked as a separate policy signal, not folded into the scheme rule.
- digest_from_mapping captures the specific bypass that defeated the GHSA-985j-fggj-xw7r fix.

## 证据模型

每条 Finding 固定字段：source、line、rule、title、severity、why、evidence。
evidence 是原始输入行的截断副本（≤200 字符），保证结论可回到输入复核。

## 一致性契约

render_text 与 render_json 只消费同一个 Report 对象；规则选择、排序、严重度过滤
全部在 audit 阶段完成。格式化函数禁止二次筛选。

## 静默可见

零 finding 时必须写一条 note。输入解析失败写 errors。
