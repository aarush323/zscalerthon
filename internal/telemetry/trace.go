package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// TraceConfig configures OTLP/HTTP trace export. internal/config fills it from the standard OTEL_* variables.
type TraceConfig struct {
	Endpoint    string            // full OTLP/HTTP traces URL; "" disables tracing (no exporter, no goroutine, no network)
	Encoding    string            // "http/protobuf" (default) or "http/json"
	Headers     map[string]string // extra export headers (collector credentials); never logged
	Timeout     time.Duration     // per export request
	ServiceName string
	BrokerID    string  // service.instance.id
	Version     string  // service.version
	Sampler     string  // always_on | always_off | traceidratio | parentbased_always_on | parentbased_always_off | parentbased_traceidratio
	SamplerArg  float64 // ratio for the traceidratio samplers
}

// Tracing is the broker's tracer. Tracer is nil when tracing is disabled; the gateway then creates no spans.
type Tracing struct {
	Tracer   trace.Tracer
	shutdown func(context.Context) error
}

// Shutdown flushes queued spans and stops the exporter (a no-op when disabled).
func (t *Tracing) Shutdown(ctx context.Context) error {
	if t == nil || t.shutdown == nil {
		return nil
	}
	return t.shutdown(ctx)
}

// Batching limits: spans are queued in memory and exported off the request path; when the queue is full new spans
// are dropped, never blocking a call (an unreachable collector costs observability, not availability).
const (
	maxQueue      = 2048
	maxBatch      = 512
	batchInterval = 5 * time.Second
)

// NewTracing builds the tracer. With an empty endpoint it returns a disabled Tracing and does nothing else.
// Every exporter and SDK setting is passed explicitly, so the effective configuration is what internal/config
// read; the exporter uses its own HTTP client with no proxy and no redirects.
func NewTracing(cfg TraceConfig) (*Tracing, error) {
	if cfg.Endpoint == "" {
		return &Tracing{}, nil
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.ServiceName == "" {
		cfg.ServiceName = "zt-broker"
	}
	sampler, err := newSampler(cfg.Sampler, cfg.SamplerArg)
	if err != nil {
		return nil, err
	}
	enc := otlptracehttp.EncodingProtobuf
	switch cfg.Encoding {
	case "", "http/protobuf":
	case "http/json":
		enc = otlptracehttp.EncodingJSON
	default:
		return nil, fmt.Errorf("unsupported OTLP protocol %q (only http/protobuf and http/json)", cfg.Encoding)
	}
	client := &http.Client{
		Timeout:       cfg.Timeout,
		Transport:     &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 2, IdleConnTimeout: 90 * time.Second, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	opts := []otlptracehttp.Option{
		otlptracehttp.WithEndpointURL(cfg.Endpoint),
		otlptracehttp.WithEncoding(enc),
		otlptracehttp.WithHTTPClient(client),
		otlptracehttp.WithTimeout(cfg.Timeout),
		otlptracehttp.WithHeaders(cfg.Headers),
		otlptracehttp.WithRetry(otlptracehttp.RetryConfig{Enabled: true, InitialInterval: time.Second, MaxInterval: 5 * time.Second, MaxElapsedTime: 30 * time.Second}),
	}
	exp, err := otlptracehttp.New(context.Background(), opts...) // HTTP: no connection is made until the first export
	if err != nil {
		return nil, fmt.Errorf("otlp trace exporter: %w", err)
	}
	attrs := []attribute.KeyValue{attribute.String("service.name", cfg.ServiceName)}
	if cfg.BrokerID != "" {
		attrs = append(attrs, attribute.String("service.instance.id", cfg.BrokerID))
	}
	if cfg.Version != "" {
		attrs = append(attrs, attribute.String("service.version", cfg.Version))
	}
	limits := sdktrace.SpanLimits{AttributeValueLengthLimit: 256, AttributeCountLimit: 32, EventCountLimit: 8, LinkCountLimit: 0,
		AttributePerEventCountLimit: 8, AttributePerLinkCountLimit: 0}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp, sdktrace.WithMaxQueueSize(maxQueue), sdktrace.WithMaxExportBatchSize(maxBatch),
			sdktrace.WithBatchTimeout(batchInterval), sdktrace.WithExportTimeout(cfg.Timeout)),
		sdktrace.WithResource(resource.NewSchemaless(attrs...)),
		sdktrace.WithSampler(sampler),
		sdktrace.WithRawSpanLimits(limits),
	)
	return &Tracing{Tracer: tp.Tracer("github.com/aarush323/zscalerthon/internal/gateway"), shutdown: tp.Shutdown}, nil
}

// newSampler maps OTEL_TRACES_SAMPLER values. The default is always_on, not the OTel default parentbased_always_on:
// the agent is untrusted, and honouring its sampled flag would let it switch tracing of its own calls off.
func newSampler(name string, arg float64) (sdktrace.Sampler, error) {
	if arg < 0 || arg > 1 {
		return nil, errors.New("trace sampler ratio must be in [0, 1]")
	}
	switch name {
	case "", "always_on":
		return sdktrace.AlwaysSample(), nil
	case "always_off":
		return sdktrace.NeverSample(), nil
	case "traceidratio":
		return sdktrace.TraceIDRatioBased(arg), nil
	case "parentbased_always_on":
		return sdktrace.ParentBased(sdktrace.AlwaysSample()), nil
	case "parentbased_always_off":
		return sdktrace.ParentBased(sdktrace.NeverSample()), nil
	case "parentbased_traceidratio":
		return sdktrace.ParentBased(sdktrace.TraceIDRatioBased(arg)), nil
	}
	return nil, fmt.Errorf("unsupported trace sampler %q", name)
}
