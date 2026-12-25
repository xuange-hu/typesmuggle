# typesmuggle


[![ci](https://github.com/xuange-hu/typesmuggle/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/typesmuggle/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/typesmuggle/releases/tag/v1)

**Pydantic AI CVE-2026-149781：工具返回的普通数据被「按形状」重塑成 ImageUrl/DocumentUrl/UploadedFile，模型带着应用凭据去读 s3:// 对象。typesmuggle 把这条类型混淆链钉在声明上。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd typesmuggle
python -m pip install "typesmuggle @ git+https://github.com/xuange-hu/typesmuggle@v1"
python -m typesmuggle --results config/results.json
python -m typesmuggle --results config/results.json --format json
python -m typesmuggle --results config/results.json --fail-on critical
```

第一条命令输出：

```text
typesmuggle report
  scanned   : 3
  findings  : 5
  [critical] TS001 results.json:1 mapping reshaped into file object
             evidence: fetch_doc: mapping -> DocumentUrl
  [critical] TS002 results.json:1 non-HTTP scheme resolved with app credentials
             evidence: fetch_doc: s3://
  [critical] TS001 results.json:2 mapping reshaped into file object
             evidence: get_img: mapping -> ImageUrl
  [high    ] TS003 results.json:4 force_download allow-local
             evidence: force_download=allow-local
  [high    ] TS004 results.json:5 digest in mapping is honored
             evidence: digest_from_mapping=true
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| TS001 | critical | a tool-result mapping is rebuilt as ImageUrl/DocumentUrl/UploadedFile by shape |
| TS002 | critical | s3/gs/file URL is resolved using the application's credentials |
| TS003 | high | download policy disables private-network protection |
| TS004 | high | file digest carried in attacker-controlled mapping is trusted |

## 设计要点

- A mapping is only dangerous when it is reshaped into a file-shaped type by its serialized shape.
- Non-HTTP schemes (s3/gs/file) are escalated because the model provider resolves them with application credentials.
- force_download=allow-local is tracked as a separate policy signal, not folded into the scheme rule.
- digest_from_mapping captures the specific bypass that defeated the GHSA-985j-fggj-xw7r fix.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026-12 CVE-2026-149781 / GHSA-985j-fggj-xw7r：CodeMode 与 deferred tool results 把 mapping 反序列化成文件对象，force_download='allow-local' 关闭内网阻断，s3:// gs:// 用应用凭据解析。与 domainbind(v7) 的域名绑定失效不同：这里是类型形状→文件 sink。

## 许可

MIT — xuange-hu
