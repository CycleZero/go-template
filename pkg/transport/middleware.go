package transport

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"gin-template/conf"
	"gin-template/pkg/common"
	"gin-template/pkg/errs"
	"gin-template/pkg/log"
	"gin-template/pkg/response"
	"gin-template/pkg/trace"

	"github.com/go-kratos/kratos/v3/middleware"
	"github.com/go-kratos/kratos/v3/middleware/recovery"
	"github.com/go-kratos/kratos/v3/transport"
	khttp "github.com/go-kratos/kratos/v3/transport/http"
	"github.com/golang-jwt/jwt/v5"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// 网关身份头：终态由网关做鉴权后下发；本服务在 trust_gateway_identity 时直接信任。
const (
	headerGatewayUserID = "x-md-global-auth-user-id"
	headerAuthorization = "Authorization"
)

// defaultCORSOrigins 本地开发 + Tauri 桌面端的默认白名单。
//
// 注意：绝不使用 "*" + Allow-Credentials 的非法组合（浏览器会拒绝），
// 也绝不把 Origin 原样反射给未授权来源。
var defaultCORSOrigins = []string{
	"http://localhost:3000",
	"http://localhost:5173",
	"http://127.0.0.1:5173",
	"tauri://localhost",
	"http://tauri.localhost",
}

// Middlewares 汇总中间件与过滤器。
//
// 顺序在这里**写死一次**：中间件数组第一个为最外层，过滤器同理。
// 不再依赖包级可变注册表与 "中间件注册未完成" 的 panic。
type Middlewares struct {
	chain   []middleware.Middleware
	filters []khttp.FilterFunc
}

// NewMiddlewares 按固定顺序装配中间件链。
func NewMiddlewares(cfg *conf.Bootstrap, logger *slog.Logger) *Middlewares {
	return &Middlewares{
		chain: []middleware.Middleware{
			recovery.Recovery(recovery.WithLogger(logger)), // panic → 500 统一信封
			traceIDMiddleware(),                            // X-Request-ID 回写
			metadataMiddleware(),                           // 请求元数据 → ctx
			authMiddleware(cfg),                            // 网关身份头 / 本地 JWT
		},
		filters: []khttp.FilterFunc{
			accessLogFilter(logger),        // 最外层：状态码、耗时、响应大小
			traceFilter(cfg.ServiceName()), // OTel server span（同时回写请求 ID 头）
			corsFilter(cfg.GetServer().GetHttp().GetCorsAllowOrigins()),
		},
	}
}

// traceIDMiddleware 把链路 TraceID 写入响应头 X-Request-ID。
//
// 请求 ID 就是 TraceID：响应头 ≡ 响应体 trace_id ≡ 日志 trace.id ≡ 链路 TraceID，
// 客户端只需一个 ID 就能在日志/链路平台检索整条请求。
func traceIDMiddleware() middleware.Middleware {
	return func(next middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			if id := trace.TraceID(ctx); id != "" {
				if tr, ok := transport.FromServerContext(ctx); ok {
					tr.ReplyHeader().Set(response.HeaderRequestID, id)
				}
			}
			return next(ctx, req)
		}
	}
}

// metadataMiddleware 为每个请求补充客户端 IP、UA、TraceID。
func metadataMiddleware() middleware.Middleware {
	return func(next middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			md := &common.RequestMetadata{TraceID: trace.TraceID(ctx)}
			if r, ok := khttp.RequestFromServerContext(ctx); ok {
				md.UserAgent = r.UserAgent()
				md.ClientIP = clientIP(r)
			}
			return next(common.WithMetadata(ctx, md), req)
		}
	}
}

// authMiddleware 身份解析，双模：
//
//  1. trust_gateway_identity=true：直接读网关下发的 x-md-global-auth-user-id（生产终态）
//  2. 否则：本地解析 Authorization: Bearer <JWT>（HS256，显式限定算法）
//
// require_auth=true 时鉴权失败返回 401（统一信封）；默认可选鉴权，
// 只填充身份、不拦截请求，便于灰度迁移到网关。
func authMiddleware(cfg *conf.Bootstrap) middleware.Middleware {
	sec := cfg.GetSecurity()
	optional := !sec.GetRequireAuth()

	return func(next middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			uid, err := resolveUserID(ctx, sec)
			if err != nil {
				if optional {
					return next(ctx, req)
				}
				return nil, err
			}
			if md := common.Metadata(ctx); md != nil {
				md.UserID = uid
			}
			return next(ctx, req)
		}
	}
}

// resolveUserID 解析当前用户 ID；0 表示匿名。
func resolveUserID(ctx context.Context, sec *conf.Security) (uint, error) {
	tr, ok := transport.FromServerContext(ctx)
	if !ok {
		return 0, nil
	}

	if sec.GetTrustGatewayIdentity() {
		return parseUintHeader(tr.RequestHeader().Get(headerGatewayUserID)), nil
	}

	raw := strings.TrimPrefix(tr.RequestHeader().Get(headerAuthorization), "Bearer ")
	if raw == "" {
		return 0, nil
	}

	token, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) {
		return []byte(sec.GetJwtSecret()), nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || !token.Valid {
		return 0, errs.Unauthorized("无效的认证令牌").WithCause(err)
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return 0, errs.Unauthorized("无效的认证令牌")
	}
	if v, ok := claims["user_id"]; ok {
		switch n := v.(type) {
		case float64:
			return uint(n), nil
		case string:
			return parseUintHeader(n), nil
		}
	}
	return 0, nil
}

// accessLogFilter 结构化访问日志；状态码/响应大小需要直接包 ResponseWriter。
func accessLogFilter(logger *slog.Logger) khttp.FilterFunc {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			sw := &statusWriter{ResponseWriter: w}

			next.ServeHTTP(sw, r)

			log.WithContext(logger, r.Context()).Info("http 请求",
				"method", r.Method,
				"path", r.URL.Path,
				"status", sw.statusCode(),
				"cost_ms", time.Since(start).Milliseconds(),
				"client_ip", clientIP(r),
				"resp_size", sw.bytes,
				"request_id", sw.Header().Get(response.HeaderRequestID),
			)
		})
	}
}

// traceFilter 用 otelhttp 产生 server span，并保证响应写出前带上请求 ID。
func traceFilter(serviceName string) khttp.FilterFunc {
	return func(next http.Handler) http.Handler {
		return otelhttp.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if id := trace.TraceID(r.Context()); id != "" {
				w.Header().Set(response.HeaderRequestID, id)
			}
			next.ServeHTTP(w, r)
		}), serviceName)
	}
}

// corsFilter 白名单 CORS。
//
// 规则：
//   - 只回显命中白名单的 Origin，并输出 Vary: Origin（缓存安全）
//   - 不使用 "*" + Allow-Credentials（非法组合）
//   - 预检 OPTIONS 直接 204，不进入业务路由
func corsFilter(configured []string) khttp.FilterFunc {
	allow := configured
	if len(allow) == 0 {
		allow = defaultCORSOrigins
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin != "" && originAllowed(origin, allow) {
				h := w.Header()
				h.Set("Access-Control-Allow-Origin", origin)
				h.Set("Access-Control-Allow-Credentials", "true")
				h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS")
				h.Set("Access-Control-Allow-Headers", "Origin, X-Requested-With, Content-Type, Accept, Authorization")
				h.Set("Access-Control-Max-Age", "86400")
				h.Add("Vary", "Origin")
			}

			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func originAllowed(origin string, allow []string) bool {
	return slices.Contains(allow, origin)
}

// statusWriter 记录状态码与响应体大小。
type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.bytes += n
	return n, err
}

// Unwrap 支持 http.ResponseController 访问底层 writer（Flush/超时等）。
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) statusCode() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

// clientIP 取客户端 IP（优先代理头，其次 RemoteAddr）。
func clientIP(r *http.Request) string {
	if ip := r.Header.Get("X-Real-IP"); ip != "" {
		return ip
	}
	if ip := r.Header.Get("X-Forwarded-For"); ip != "" {
		if first, _, ok := strings.Cut(ip, ","); ok {
			return strings.TrimSpace(first)
		}
		return strings.TrimSpace(ip)
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func parseUintHeader(v string) uint {
	n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return 0
	}
	return uint(n)
}
