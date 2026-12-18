package xmlstream

import (
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestTwoByteTagDoesNotStall(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	done := make(chan Token, 1)
	errCh := make(chan error, 1)
	go func() {
		r := NewReader(server)
		tok, err := r.Next()
		if err != nil {
			errCh <- err
			return
		}
		done <- tok
	}()

	// Write a 2-byte inner tag without closing the socket.
	if _, err := io.WriteString(client, "<a></a>"); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case tok := <-done:
		if tok.Kind != KindStanza || tok.Stanza == nil || tok.Stanza.Local != "a" {
			t.Fatalf("unexpected token: %+v", tok)
		}
	case err := <-errCh:
		t.Fatalf("Next error: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("Reader.Next stalled on 2-byte tag <a>")
	}
}

func TestRejectBinaryPrefixTLSClientHello(t *testing.T) {
	// TLS 1.2 ClientHello starts with 0x16 0x03 0x01.
	r := NewReader(strings.NewReader("\x16\x03\x01\x00\x05hello"))
	_, err := r.Next()
	if !errors.Is(err, ErrInvalidStream) {
		t.Fatalf("err = %v, want ErrInvalidStream", err)
	}
}

func TestTruncatedStanzaReturnsUnexpectedEOF(t *testing.T) {
	if _, err := Parse("<message to='2@a'><body>unclosed"); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Parse truncated err = %v, want io.ErrUnexpectedEOF", err)
	}
	r := NewReader(strings.NewReader("<message to='2@a'><body>unclosed"))
	if _, err := r.Next(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Reader truncated err = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestStreamCloseMatchesStreamTag(t *testing.T) {
	r := NewReader(strings.NewReader(`<stream:stream to='a'></stream:stream>`))
	tok, err := r.Next()
	if err != nil || tok.Kind != KindStreamOpen {
		t.Fatalf("open: tok=%+v err=%v", tok, err)
	}
	tok, err = r.Next()
	if err != nil || tok.Kind != KindStreamClose {
		t.Fatalf("close: tok=%+v err=%v", tok, err)
	}

	rBad := NewReader(strings.NewReader(`<stream:stream to='a'></wrong>`))
	if _, err := rBad.Next(); err != nil {
		t.Fatalf("open bad: %v", err)
	}
	if _, err := rBad.Next(); !errors.Is(err, ErrInvalidStream) {
		t.Fatalf("mismatched close err = %v, want ErrInvalidStream", err)
	}
}

func TestPIAndDOCTYPEAndAttrsAndNumericRefs(t *testing.T) {
	input := "<?xml version='1.0'?><??><!DOCTYPE stream [<!ENTITY x \"y\">]>" +
		"<stream:stream\tto='a'\r\nfrom='&#65;&#x42;&amp;lt;' version=\"1.0\">" +
		"<message id='1'><!-- comment --><body><![CDATA[hi <world>]]></body></message>" +
		"</stream:stream>"
	r := NewReader(strings.NewReader(input))

	tok, err := r.Next()
	if err != nil || tok.Kind != KindStreamOpen {
		t.Fatalf("open: tok=%+v err=%v", tok, err)
	}
	if tok.Attrs["to"] != "a" {
		t.Fatalf("to = %q, want a", tok.Attrs["to"])
	}
	if tok.Attrs["from"] != "AB&lt;" {
		t.Fatalf("from = %q, want AB&lt;", tok.Attrs["from"])
	}
	tok, err = r.Next()
	if err != nil || tok.Kind != KindStanza {
		t.Fatalf("stanza: tok=%+v err=%v", tok, err)
	}
	if body := tok.Stanza.Child("body"); body == nil || body.Text != "hi <world>" {
		t.Fatalf("unexpected body: %+v", body)
	}
	tok, err = r.Next()
	if err != nil || tok.Kind != KindStreamClose {
		t.Fatalf("close: tok=%+v err=%v", tok, err)
	}
}

func TestNamespaceResetSerialization(t *testing.T) {
	n, err := Parse(`<a xmlns="urn:one"><b xmlns=""/></a>`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got := n.Serialize()
	want := `<a xmlns="urn:one"><b xmlns=""/></a>`
	if got != want {
		t.Fatalf("Serialize() = %q, want %q", got, want)
	}
}

func TestDuplicateAttributesRejectedAndDeduped(t *testing.T) {
	if _, err := Parse(`<message from="2@a" from="1@a"/>`); !errors.Is(err, ErrDuplicateAttr) {
		t.Fatalf("exact dup err = %v, want ErrDuplicateAttr", err)
	}
	if _, err := Parse(`<message from="2@a" FROM="1@a"/>`); !errors.Is(err, ErrDuplicateAttr) {
		t.Fatalf("case-variant dup err = %v, want ErrDuplicateAttr", err)
	}
	n := &Node{
		Local: "message",
		Attrs: []Attr{{Local: "from", Value: "spoof"}, {Local: "FROM", Value: "spoof2"}, {Local: "to", Value: "2@a"}},
	}
	n.Set("from", "1@a/om")
	if len(n.Attrs) != 2 {
		t.Fatalf("expected 2 attrs after Set dedupe, got %+v", n.Attrs)
	}
	if n.Get("from") != "1@a/om" {
		t.Fatalf("from = %q, want 1@a/om", n.Get("from"))
	}
}

func TestIllegalControlCharsRejectedAndStripped(t *testing.T) {
	r := NewReader(strings.NewReader("<message><body>bad\x00char</body></message>"))
	if _, err := r.Next(); !errors.Is(err, ErrIllegalControlChar) {
		t.Fatalf("reader control char err = %v, want ErrIllegalControlChar", err)
	}
	if _, err := Parse("<message><body>bad\x07char</body></message>"); !errors.Is(err, ErrIllegalControlChar) {
		t.Fatalf("Parse control char err = %v, want ErrIllegalControlChar", err)
	}
	n := New("message", "id", "a\x00\x01b")
	b := New("body")
	b.Text = "ok\x0b\x0c\x1ftext"
	n.AddChild(b)
	ser := n.Serialize()
	if strings.ContainsAny(ser, "\x00\x01\x0b\x0c\x1f") {
		t.Fatalf("serialized output contains illegal control char: %q", ser)
	}
	if !strings.Contains(ser, `id="ab"`) || !strings.Contains(ser, `<body>oktext</body>`) {
		t.Fatalf("unexpected sanitized serialization: %q", ser)
	}
}

func TestSizeAndDepthLimits(t *testing.T) {
	// Exceed MaxTagSize on opening tag.
	bigTag := "<message a=\"" + strings.Repeat("x", MaxTagSize+10) + "\"/>"
	if _, err := NewReader(strings.NewReader(bigTag)).Next(); !errors.Is(err, ErrTagTooLarge) {
		t.Fatalf("big tag err = %v, want ErrTagTooLarge", err)
	}

	// Exceed MaxStanzaSize.
	bigBody := "<message><body>" + strings.Repeat("a", MaxStanzaSize+10) + "</body></message>"
	if _, err := NewReader(strings.NewReader(bigBody)).Next(); !errors.Is(err, ErrStanzaTooLarge) {
		t.Fatalf("big stanza err = %v, want ErrStanzaTooLarge", err)
	}

	// Exceed MaxDepth.
	var deep strings.Builder
	for i := 0; i < MaxDepth+2; i++ {
		deep.WriteString("<a>")
	}
	for i := 0; i < MaxDepth+2; i++ {
		deep.WriteString("</a>")
	}
	if _, err := NewReader(strings.NewReader(deep.String())).Next(); !errors.Is(err, ErrMaxDepth) {
		t.Fatalf("deep stanza err = %v, want ErrMaxDepth", err)
	}
}

func TestReaderSkipLimitAndCharDataBuilder(t *testing.T) {
	// Excessive consecutive whitespace before a stanza must fail cleanly.
	spaces := strings.Repeat(" ", MaxSkipBytes+10) + "<message/>"
	if _, err := NewReader(strings.NewReader(spaces)).Next(); !errors.Is(err, ErrSkipLimitExceeded) {
		t.Fatalf("excessive whitespace err = %v, want ErrSkipLimitExceeded", err)
	}

	// Excessive repeated comments before a stanza must also hit ErrSkipLimitExceeded.
	comment := "<!--" + strings.Repeat("c", 1024) + "-->"
	manyComments := strings.Repeat(comment, (MaxSkipBytes/len(comment))+2) + "<message/>"
	if _, err := NewReader(strings.NewReader(manyComments)).Next(); !errors.Is(err, ErrSkipLimitExceeded) {
		t.Fatalf("excessive comments err = %v, want ErrSkipLimitExceeded", err)
	}

	// Many CharData chunks assemble cleanly via strings.Builder.
	chunks := strings.Repeat("ab&amp;", 2000)
	node, err := Parse("<message><body>" + chunks + "</body></message>")
	if err != nil {
		t.Fatalf("Parse chunked CharData: %v", err)
	}
	want := strings.Repeat("ab&", 2000)
	if got := node.Child("body").Text; got != want {
		t.Fatalf("chunked body len = %d, want %d", len(got), len(want))
	}
}
