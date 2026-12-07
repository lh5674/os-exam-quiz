# 操作系统刷题

Flask 提供注册和登录，SQLite 保存账号。刷题进度按账号保存在当前浏览器。

## 部署

使用 Python 3.10 或更新版本。安装依赖后，通过 Waitress 启动应用。

```sh
python -m pip install -r requirements.txt
waitress-serve --listen=0.0.0.0:8080 app:app
```

如果平台指定了端口，启动时使用该端口。将 `QUIZ_DB_PATH` 设置为持久化磁盘上的绝对路径，例如 `/data/quiz.sqlite3`。应用进程需要对该目录有写权限。数据库首次启动时自动创建。使用一个应用实例，并定期备份数据库。

公开访问时，在托管平台或反向代理启用 HTTPS，并为应用设置 `QUIZ_HTTPS=1`。注册入口为 `/register`。
