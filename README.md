# Qwen OAuth 2.0 Go 完整示例

这是一个完整的 Qwen OAuth 2.0 设备流认证示例，包含申请、存储、使用等全部流程。

## 🚀 快速开始

### 1. 运行交互式模式
```bash
go run main.go
```

### 2. 使用命令行参数
```bash
# 开始认证流程
go run main.go auth

# 检查令牌状态
go run main.go check

# 使用令牌
go run main.go use

# 清除令牌
go run main.go clear
```

## 📋 完整流程说明

### 1. **申请流程 (Authentication)**
- 生成 PKCE 验证器和挑战码
- 向 `https://chat.qwen.ai/api/v1/oauth2/device/code` 发送设备码请求
- 获取设备码、用户码和验证URL
- 显示认证信息并等待用户完成认证
- 轮询令牌直到用户完成认证

### 2. **存储流程 (Storage)**
- 令牌加密存储在 `~/.config/qwen-oauth-go/token.json`
- 使用安全的文件权限 (0600)
- 包含访问令牌、刷新令牌和过期时间
- PKCE 验证器临时存储并在认证后清除

### 3. **使用流程 (Usage)**
- 检查令牌是否有效
- 如果过期则自动重新认证
- 返回有效的 OAuth 令牌用于 API 调用
- 提供令牌状态检查功能

## 🏗️ 项目结构

```
main.go                   # 完整的示例代码
go.mod                    # Go 模块定义
README.md                 # 使用说明
```

## 🔐 安全特性

- **PKCE**: 防止授权码拦截攻击
- **安全存储**: 令牌文件权限限制
- **HTTPS**: 所有通信加密
- **过期检查**: 自动处理令牌过期

## 🛠️ 使用示例

### 交互式模式
```
qwen-oauth> auth
🚀 Starting Qwen OAuth Authentication...
1. Requesting device code...
2. Authentication required:
   =============================================
   🌐 Visit: https://chat.qwen.ai?user_code=ABCD-EFGH
   🔑 Enter code: ABCD-EFGH
   =============================================

qwen-oauth> check
✅ Valid token found
   Expires at: 2024-01-01T12:00:00Z
   Remaining: 1h30m0s

qwen-oauth> use
Using token to call API...
✅ Token is ready for API usage
```

### 程序化使用
```go
client, _ := NewOAuthClient()

// 自动处理认证和令牌获取
token, err := client.GetValidToken()
if err != nil {
    log.Fatal(err)
}

// 使用令牌调用API
// ...
```

## 📄 许可证

MIT License