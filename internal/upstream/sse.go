// Package upstream implements the broker's Streamable HTTP and stdio upstream MCP clients,
// including SSE framing with cumulative size caps, circuit breaking, and per-principal child supervision
// (PROXY D3, D12, D15).
package upstream

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/aarush323/zscalerthon/internal/gateway"
)

// parseSSE reads a text/event-stream from r and invokes onEvent for each non-empty event's data payload.
// It enforces both per-event (maxEventBytes) and cumulative (maxTotalBytes) caps (PROXY D15),
// returning gateway.ErrUpstreamTooLarge if either is exceeded.
func parseSSE(r io.Reader, maxEventBytes, maxTotalBytes int, onEvent func(data []byte) error) (int, error) {
	br := bufio.NewReaderSize(r, 32<<10)
	var (
		totalBytes int
		eventData  bytes.Buffer
		hasData    bool
	)

	dispatch := func() error {
		if !hasData {
			return nil
		}
		payload := make([]byte, eventData.Len())
		copy(payload, eventData.Bytes())
		eventData.Reset()
		hasData = false
		return onEvent(payload)
	}

	for {
		line, rawLen, err := readSSELine(br, maxEventBytes)
		totalBytes += rawLen
		if totalBytes > maxTotalBytes {
			return totalBytes, fmt.Errorf("%w: cumulative SSE stream exceeded %d bytes", gateway.ErrUpstreamTooLarge, maxTotalBytes)
		}
		if errors.Is(err, errLineTooLong) {
			return totalBytes, fmt.Errorf("%w: SSE line exceeded %d bytes", gateway.ErrUpstreamTooLarge, maxEventBytes)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return totalBytes, err
		}

		// Strip trailing CR from CRLF.
		line = bytes.TrimSuffix(line, []byte{'\r'})

		if len(line) == 0 {
			if derr := dispatch(); derr != nil {
				return totalBytes, derr
			}
		} else if line[0] != ':' {
			// SSE field: "field: value" or "field"
			field, val, hasColon := bytes.Cut(line, []byte{':'})
			if hasColon && len(val) > 0 && val[0] == ' ' {
				val = val[1:]
			}
			if bytes.Equal(field, []byte("data")) {
				if hasData {
					if eventData.Len()+1+len(val) > maxEventBytes {
						return totalBytes, fmt.Errorf("%w: SSE event exceeded %d bytes", gateway.ErrUpstreamTooLarge, maxEventBytes)
					}
					eventData.WriteByte('\n')
				} else if len(val) > maxEventBytes {
					return totalBytes, fmt.Errorf("%w: SSE event exceeded %d bytes", gateway.ErrUpstreamTooLarge, maxEventBytes)
				}
				eventData.Write(val)
				hasData = true
			}
		}

		if errors.Is(err, io.EOF) {
			if derr := dispatch(); derr != nil {
				return totalBytes, derr
			}
			return totalBytes, nil
		}
	}
}

var errLineTooLong = errors.New("sse line exceeds cap")

// readSSELine reads one '\n'-terminated line up to maxBytes, returning the line without '\n',
// the raw bytes consumed, and any error.
func readSSELine(br *bufio.Reader, maxBytes int) ([]byte, int, error) {
	var buf []byte
	rawLen := 0
	for {
		frag, err := br.ReadSlice('\n')
		rawLen += len(frag)
		hasNL := len(frag) > 0 && frag[len(frag)-1] == '\n'
		if hasNL {
			frag = frag[:len(frag)-1]
		}
		if len(buf)+len(frag) > maxBytes {
			return nil, rawLen, errLineTooLong
		}
		if len(frag) > 0 {
			buf = append(buf, frag...)
		}
		if err == nil {
			return buf, rawLen, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf, rawLen, err
	}
}
