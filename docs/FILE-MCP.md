# 单实例文件 MCP

Hub 可在自身的 HTTP 服务中提供只读 Streamable HTTP 端点 `<SERVICE_URL>/mcp`。Web、REST 和 MCP 共用实例账号、路径授权、Meilisearch 搜索与原生下载票据。联邦目录是可选的实例发现入口。

## 启用与连接

1. 在 Hub 使用的 Python 3.11+ 环境安装 CloudFile Toolkit 0.2.0 的 wheel 和依赖。可在 Toolkit 根目录运行 `uv build` 构建，再用 Hub 解释器执行 `python -m pip install /path/to/cloudfile_mcp-0.2.0-py3-none-any.whl`。容器部署应将该步骤放入派生镜像。Linux Hub 需允许启动受限的邮件解析子进程。
2. 在 `seahub_settings.py` 添加 `CF_ENABLE_FILE_MCP = True` 并重启 Hub。默认关闭。确认 SERVICE_URL 含公开站点及部署前缀，INNER_FILE_SERVER_ROOT 从 Hub 可达。搜索沿用实例的 Meilisearch 配置。
3. 在原生 MCP 客户端选择 Streamable HTTP，通过 HTTPS 连接端点，以 `Authorization: Bearer <本人的 Hub API Token>` 认证，凭据放入客户端密钥配置。使用预配置令牌；浏览器 Cookie 和 OAuth 自动注册不属于该入口。启用后无需运行独立 HTTP 进程或维护个人密钥映射。已有 Toolkit stdio 和旧实例适配器可继续使用。

| 工具 | 结果 |
|---|---|
| search_files | 在指定库或共享子目录内返回有权命中的文件，使用服务端游标翻页 |
| list_directory | 在指定目录内列出当前用户可见项，使用 next_offset 翻页 |
| get_status | 查询指定文件或目录的对象版本、直接和继承定版状态；文件附当前路径链接 |
| read_version | 重新授权，仅在指定原生文件的当前对象版本与一次性票据 oid 均匹配时读取；换版返回 VERSION_CHANGED |

单次 MCP 请求上限 64 KiB。读取上限 4 MiB，正文最多 32,000 字符；EML/MSG 返回邮件头及最多 100 个附件名称。邮件解析有独立内存和时间上限。关闭 MCP 后，实例已有的文件服务和 REST 入口继续工作。

## 定向验收

使用已索引、允许读取的 UTF-8 文本或邮件样例。设置 CLOUDFILE_URL、CLOUDFILE_TEST_REPO、CLOUDFILE_TEST_PATH、CLOUDFILE_USER_TOKEN 和 CLOUDFILE_DENIED_TOKEN；第二个用户应无权访问样例所在目录。在安装了 MCP 客户端依赖的环境运行 `python tests/check_file_mcp.py`。脚本通过 SDK 对照两个用户的 REST 与 MCP 结果，并验证无身份访问和对象版本不匹配。若只获共享子目录权限，从该子目录开始检索。
