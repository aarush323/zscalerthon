package transport

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
)

const (
	// DefaultStdioMaxLineBytes is the downstream stdio line cap (8 MiB, PROXY D15).
	DefaultStdioMaxLineBytes = 8 << 20
	// DefaultStdioStreamID identifies the single downstream stdio stream.
	DefaultStdioStreamID = "stdio"
)

// StdioConfig configures the downstream stdio transport (PROXY D3).
type StdioConfig struct {
	StaticToken     string // from config.Proxy.AgentTokenFromEnv (ZT_AGENT_TOKEN)
	StreamID        string // default "stdio"
	MaxLineBytes    int    // default 8 MiB
	MaxDepth        int    // default 64
	OnPreAuthReject func(reason string)
	Logger          *slog.Logger
}

// StdioServer reads newline-delimited JSON-RPC messages from In, dispatches them concurrently
// to a gateway.Handler, and serialises all responses and notifications to Out.
type StdioServer struct {
	cfg     StdioConfig
	in      io.Reader
	out     io.Writer
	handler gateway.Handler
	log     *slog.Logger
	writeMu sync.Mutex
}

// NewStdioServer builds a StdioServer over in and out.
func NewStdioServer(cfg StdioConfig, in io.Reader, out io.Writer, handler gateway.Handler) *StdioServer {
	if cfg.StreamID == "" {
		cfg.StreamID = DefaultStdioStreamID
	}
	if cfg.MaxLineBytes <= 0 {
		cfg.MaxLineBytes = DefaultStdioMaxLineBytes
	}
	if cfg.MaxDepth <= 0 {
		cfg.MaxDepth = DefaultMaxDepth
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &StdioServer{
		cfg:     cfg,
		in:      in,
		out:     out,
		handler: handler,
		log:     log,
	}
}

// Serve reads lines until EOF or ctx cancellation, waiting for in-flight handlers to finish before returning.
// Invalid or over-limit lines receive -32700 Parse error (no id) without terminating the stream (PROXY D3).
func (s *StdioServer) Serve(ctx context.Context) error {
	br := bufio.NewReaderSize(s.in, 64<<10)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, tooLong, err := readBoundedLine(br, s.cfg.MaxLineBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if tooLong {
			s.preAuthReject("stdio_line_too_long")
			_ = s.writeLine(jsonrpc.ErrorResponse(jsonrpc.ID{}, jsonrpc.NewError(jsonrpc.CodeParseError, "line exceeds size limit")))
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(bytes.TrimSpace(line)) == 0 {
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}

		receivedAt := time.Now()
		msg, parseErr := jsonrpc.Parse(line, jsonrpc.Limits{
			MaxBytes: s.cfg.MaxLineBytes,
			MaxDepth: s.cfg.MaxDepth,
		})
		if parseErr != nil {
			s.preAuthReject("stdio_parse_error")
			_ = s.writeLine(stdioParseErrorMsg(parseErr))
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}

		in := gateway.Inbound{
			Msg:        msg,
			HTTP:       false,
			Token:      s.cfg.StaticToken,
			Stream:     s.cfg.StreamID,
			ReceivedAt: receivedAt,
		}
		wg.Add(1)
		go func(inbound gateway.Inbound) {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					s.log.Error("panic recovered in stdio transport", "panic", rec)
					if inbound.Msg != nil && !inbound.Msg.IsZeroID() {
						_ = s.writeLine(jsonrpc.ErrorResponse(inbound.Msg.ID, jsonrpc.NewError(jsonrpc.CodeInternalError, "internal error")))
					}
				}
			}()
			s.handler.Handle(ctx, inbound, &stdioResponder{srv: s})
		}(in)

		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func (s *StdioServer) writeLine(m *jsonrpc.Message) error {
	if m == nil {
		return nil
	}
	encoded := m.Encode()
	buf := make([]byte, len(encoded)+1)
	copy(buf, encoded)
	buf[len(encoded)] = '\n'

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.out.Write(buf)
	return err
}

func (s *StdioServer) preAuthReject(reason string) {
	if s.cfg.OnPreAuthReject != nil {
		s.cfg.OnPreAuthReject(reason)
	}
}

type stdioResponder struct {
	srv *StdioServer
}

func (r *stdioResponder) Notify(ctx context.Context, n *jsonrpc.Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.srv.writeLine(n)
}

func (r *stdioResponder) Reply(msg *jsonrpc.Message, _ int, _ map[string]string) error {
	return r.srv.writeLine(msg)
}

func stdioParseErrorMsg(err error) *jsonrpc.Message {
	if errors.Is(err, jsonrpc.ErrBatch) {
		return jsonrpc.ErrorResponse(jsonrpc.ID{}, jsonrpc.NewError(jsonrpc.CodeInvalidRequest, err.Error()))
	}
	var rpcErr *jsonrpc.Error
	if errors.As(err, &rpcErr) {
		return jsonrpc.ErrorResponse(jsonrpc.ID{}, rpcErr)
	}
	return jsonrpc.ErrorResponse(jsonrpc.ID{}, jsonrpc.NewError(jsonrpc.CodeParseError, "parse error"))
}

// readBoundedLine reads one '\n'-delimited line without buffering more than maxBytes.
// If a line exceeds maxBytes, remaining bytes up to the next '\n' (or EOF) are discarded
// and tooLong=true is returned so the caller can emit -32700 and continue on the next line.
func readBoundedLine(br *bufio.Reader, maxBytes int) (line []byte, tooLong bool, err error) {
	var buf []byte
	for {
		frag, rerr := br.ReadSlice('\n')
		hasNL := len(frag) > 0 && frag[len(frag)-1] == '\n'
		if hasNL {
			frag = frag[:len(frag)-1]
		}
		if !tooLong {
			if len(buf)+len(frag) > maxBytes {
				tooLong = true
				buf = nil
			} else if len(frag) > 0 {
				buf = append(buf, frag...)
			}
		}
		if rerr == nil {
			return buf, tooLong, nil
		}
		if errors.Is(rerr, bufio.ErrBufferFull) {
			continue
		}
		return buf, tooLong, rerr
	}
}
