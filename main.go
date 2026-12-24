package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"intel-dashboard/internal/handlers"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/limiter"
	"github.com/gofiber/fiber/v2/middleware/recover"
)

// cloudflareinsights.com: Web Analytics beacon injected by Cloudflare at the edge.
const contentSecurityPolicy = "default-src 'none'; " +
	"script-src 'self' https://static.cloudflareinsights.com; " +
	"style-src 'self' https://fonts.googleapis.com; " +
	"font-src https://fonts.gstatic.com; " +
	"img-src 'self' data:; " +
	"connect-src 'self' https://cloudflareinsights.com; " +
	"base-uri 'none'; " +
	"form-action 'self'; " +
	"frame-ancestors 'none'"

const permissionsPolicy = "accelerometer=(), browsing-topics=(), camera=(), geolocation=(), " +
	"gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"

func main() {
	app := fiber.New(fiber.Config{
		ReadTimeout:           10 * time.Second,
		WriteTimeout:          3 * time.Minute, // scans stream for up to 2 min
		IdleTimeout:           30 * time.Second,
		BodyLimit:             4 * 1024, // requests only carry {"target": "..."}
		DisableStartupMessage: true,
	})

	app.Use(recover.New())
	app.Use(func(c *fiber.Ctx) error {
		c.Set("Strict-Transport-Security", "max-age=31536000")
		c.Set("Content-Security-Policy", contentSecurityPolicy)
		c.Set("Permissions-Policy", permissionsPolicy)
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("X-Frame-Options", "DENY")
		c.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		return c.Next()
	})

	// ======================================================
	// STATIC + PAGES
	// ======================================================

	app.Static("/static", "./static", fiber.Static{MaxAge: 3600})
	app.Get("/", handlers.Index)
	app.Get("/healthz", handlers.Health)

	// ======================================================
	// API (rate limited per visitor)
	// ======================================================

	api := app.Group("/api")

	api.Get("/scan-stream",
		limiter.New(limiter.Config{
			Max:          5,
			Expiration:   time.Minute,
			KeyGenerator: handlers.ClientIP,
			LimitReached: func(c *fiber.Ctx) error {
				return handlers.SSEError(c, "too many scans, wait a minute")
			},
		}),
		handlers.StreamScan,
	)

	api.Get("/deep-scan",
		limiter.New(limiter.Config{
			Max:          10,
			Expiration:   time.Minute,
			KeyGenerator: handlers.ClientIP,
			LimitReached: func(c *fiber.Ctx) error {
				return handlers.SSEError(c, "too many analyses, wait a minute")
			},
		}),
		handlers.StreamDeep,
	)

	lookups := limiter.New(limiter.Config{
		Max:          30,
		Expiration:   time.Minute,
		KeyGenerator: handlers.ClientIP,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "too many requests"})
		},
	})
	api.Post("/dns", lookups, handlers.LookupDNS)
	api.Post("/whois", lookups, handlers.LookupWhois)
	api.Post("/ssl", lookups, handlers.LookupSSL)
	api.Post("/http", lookups, handlers.LookupHTTP)

	// ======================================================
	// START + GRACEFUL SHUTDOWN
	// ======================================================

	go func() {
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
		<-stop
		_ = app.ShutdownWithTimeout(10 * time.Second)
	}()

	log.Println("security-dashboard listening on :8080")
	if err := app.Listen(":8080"); err != nil {
		log.Fatal(err)
	}
}
