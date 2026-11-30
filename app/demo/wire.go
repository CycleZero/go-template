//go:build wireinject
// +build wireinject

package demo

import (
	"log/slog"

	"go-template/app/demo/conf"
	"go-template/app/demo/internal/biz"
	"go-template/app/demo/internal/data"
	"go-template/app/demo/internal/server"
	"go-template/app/demo/internal/service"
	"go-template/pkg/tx"

	khttp "github.com/go-kratos/kratos/v3/transport/http"
	"github.com/google/wire"
	"gorm.io/gorm"
)

// Provide 是 demo 服务的 Wire injector。
//
// 签名只允许出现「公开类型 + 共享基础设施」：
//   - internal/* 类型一律不能出现在参数或返回值里
//   - 否则组合根无法引用（Go internal 规则）
func Provide(
	cfg *conf.Config,
	srv *khttp.Server,
	db *gorm.DB,
	tm tx.TxManager,
	logger *slog.Logger,
) (*Module, error) {
	panic(wire.Build(
		data.ProviderSet,
		biz.ProviderSet,
		service.ProviderSet,
		server.ProviderSet,
		NewSettings,
		newModule,
	))
}
