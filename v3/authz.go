// 🚀 Fiber is an Express inspired web framework written in Go with 💖
// 📌 API Documentation: https://fiber.wiki
// 📝 Github Repository: https://github.com/gofiber/fiber

package authz

import (
	"context"
	"encoding/json"

	"github.com/gofiber/fiber/v3"
)

const (
	NoPrincipial = ""
	NoObject     = ""
	NoAction     = ""
)

// Params is the struct that holds the principal, object and action from the context.
// There needs to be a :principal, :object and :action in the context.
type Params struct {
	// Principal is the subject.
	Principal string `json:"principal" params:"principal" query:"principal" form:"principal"`
	// Object is the object.
	Object string `json:"object" params:"object" query:"object" form:"object"`
	// Action is the action.
	Action string `json:"action" params:"action" query:"action" form:"action"`
}

// Checker is the interface that wraps the Allowed method.
type Checker interface {
	// Allowed is the method that checks if the principal is allowed to perform the action on the object.
	Allowed(ctx context.Context, principal, object, action string) (bool, error)
}

// Config ...
type Config struct {
	// Next defines a function to skip this middleware when returned true.
	Next func(c fiber.Ctx) bool
	// Checker is implementing the AuthzChecker interface.
	Checker Checker
	// Object is the object resolver.
	Object Resolver
	// Action is the action resolver.
	Action Resolver
	// Principal is the principal resolver.
	Principal Resolver
	// ErrorHandler is executed when an error is returned from fiber.Handler.
	//
	// Optional. Default: DefaultErrorHandler
	ErrorHandler fiber.ErrorHandler
}

// ConfigDefault is the default config.
var ConfigDefault = Config{
	ErrorHandler: defaultErrorHandler,
	Checker:      NewNoop(),
}

// default ErrorHandler that process return error from fiber.Handler.
func defaultErrorHandler(_ fiber.Ctx, _ error) error {
	return fiber.ErrBadRequest
}

// Resolver is the interface that wraps the Resolve method.
type Resolver interface {
	// Resolves is the method that resolves the value from the context.
	Resolve(c fiber.Ctx) (string, error)
}

// Protect is a middleware that protects the handler with the given config.
func Protect(principal, object, action Resolver, config ...Config) fiber.Handler {
	cfg := configDefault(config...)

	cfg.Object = object
	cfg.Principal = principal
	cfg.Action = action

	return func(c fiber.Ctx) error {
		if cfg.Next != nil && cfg.Next(c) {
			return c.Next()
		}

		object, err := cfg.Object.Resolve(c)
		if err != nil {
			return err
		}

		principal, err := cfg.Principal.Resolve(c)
		if err != nil {
			return err
		}

		action, err := cfg.Action.Resolve(c)
		if err != nil {
			return err
		}

		allowed, err := cfg.Checker.Allowed(c.Context(), principal, object, action)
		if err != nil {
			return cfg.ErrorHandler(c, err)
		}

		if !allowed {
			return c.SendStatus(403)
		}

		return c.Next()
	}
}

// NewCheckerHandler returns a new fiber.Handler that checks if the principal can perform the action on the object.
func NewCheckerHandler(config ...Config) fiber.Handler {
	cfg := configDefault(config...)

	return func(c fiber.Ctx) error {
		if cfg.Next != nil && cfg.Next(c) {
			return c.Next()
		}

		payload := struct {
			Principal string `json:"principal"`
			Object    string `json:"object"`
			Action    string `json:"action"`
		}{}

		if err := json.Unmarshal(c.Body(), &payload); err != nil {
			return cfg.ErrorHandler(c, err)
		}

		allowed, err := cfg.Checker.Allowed(c.Context(), payload.Principal, payload.Object, payload.Action)
		if err != nil {
			return cfg.ErrorHandler(c, err)
		}

		if allowed {
			return c.SendStatus(200)
		}

		return c.SendStatus(403)
	}
}

// Helper function to set default values.
func configDefault(config ...Config) Config {
	if len(config) < 1 {
		return ConfigDefault
	}

	// Override default config
	cfg := config[0]

	if cfg.Checker == nil {
		cfg.Checker = ConfigDefault.Checker
	}

	if cfg.ErrorHandler == nil {
		cfg.ErrorHandler = ConfigDefault.ErrorHandler
	}

	if cfg.Object == nil {
		cfg.Object = ConfigDefault.Object
	}

	if cfg.Principal == nil {
		cfg.Principal = ConfigDefault.Principal
	}

	if cfg.Action == nil {
		cfg.Action = ConfigDefault.Action
	}

	return cfg
}
