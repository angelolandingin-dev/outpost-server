// Package xmlstream reads and writes the XMPP-style XML stream used by
// Output Messenger: an open-ended <stream:stream> root with sibling stanzas,
// restarted after SASL authentication.
package xmlstream

import (
	"bufio"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Node is a compact DOM representation of a stanza. Space is the resolved XML
// namespace URI (empty for elements inherited from the stream's default
// jabber:client namespace).
type Node struct {
	Space    string
	Local    string
	Attrs    []Attr
	Children []*Node
	Text     string
}

type Attr struct {
	Local string
	Value string
}

// Get returns the value of the first attribute matching local (case-insensitive).
func (n *Node) Get(local string) string {
	for _, a := range n.Attrs {
		if strings.EqualFold(a.Local, local) {
			return a.Value
		}
	}
	return ""
}

func (n *Node) Has(local string) bool {
	for _, a := range n.Attrs {
		if strings.EqualFold(a.Local, local) {
			return true
		}
	}
	return false
}

// Set replaces an existing attribute or appends it.
func (n *Node) Set(local, value string) *Node {
	for i := range n.Attrs {
		if strings.EqualFold(n.Attrs[i].Local, local) {
			n.Attrs[i].Value = value
			return n
		}
	}
	n.Attrs = append(n.Attrs, Attr{Local: local, Value: value})
	return n
}

func (n *Node) Del(local string) *Node {
	out := n.Attrs[:0]
	for _, a := range n.Attrs {
		if !strings.EqualFold(a.Local, local) {
			out = append(out, a)
		}
	}
	n.Attrs = out
	return n
}

func (n *Node) Child(local string) *Node {
	for _, c := range n.Children {
		if strings.EqualFold(c.Local, local) {
			return c
		}
	}
	return nil
}

func (n *Node) ChildrenNamed(local string) []*Node {
	var out []*Node
	for _, c := range n.Children {
		if strings.EqualFold(c.Local, local) {
			out = append(out, c)
		}
	}
	return out
}

func (n *Node) AddChild(c *Node) *Node {
	if c != nil {
		n.Children = append(n.Children, c)
	}
	return n
}

// Clone deep-copies the node tree.
func (n *Node) Clone() *Node {
	if n == nil {
		return nil
	}
	c := &Node{Space: n.Space, Local: n.Local, Text: n.Text}
	c.Attrs = append([]Attr(nil), n.Attrs...)
	for _, ch := range n.Children {
		c.Children = append(c.Children, ch.Clone())
	}
	return c
}

// New builds a simple element with local name and alternating attr key/value pairs.
func New(local string, kv ...string) *Node {
	n := &Node{Local: local}
	for i := 0; i+1 < len(kv); i += 2 {
		n.Attrs = append(n.Attrs, Attr{Local: kv[i], Value: kv[i+1]})
	}
	return n
}

// NewNS builds an element with an explicit XML namespace.
func NewNS(local, space string, kv ...string) *Node {
	n := New(local, kv...)
	n.Space = space
	return n
}

func escapeAttr(sb *strings.Builder, s string) {
	for _, r := range s {
		switch r {
		case '&':
			sb.WriteString("&amp;")
		case '<':
			sb.WriteString("&lt;")
		case '>':
			sb.WriteString("&gt;")
		case '"':
			sb.WriteString("&quot;")
		case '\'':
			sb.WriteString("&apos;")
		case '\r':
			sb.WriteString("&#13;")
		case '\n':
			sb.WriteString("&#10;")
		case '\t':
			sb.WriteString("&#9;")
		default:
			sb.WriteRune(r)
		}
	}
}

func escapeText(sb *strings.Builder, s string) {
	for _, r := range s {
		switch r {
		case '&':
			sb.WriteString("&amp;")
		case '<':
			sb.WriteString("&lt;")
		case '>':
			sb.WriteString("&gt;")
		case '\r':
			sb.WriteString("&#13;")
		default:
			sb.WriteRune(r)
		}
	}
}

// Serialize renders the node as XML. inheritedNS is the default namespace
// currently in scope from the enclosing element/stream.
func (n *Node) Serialize() string {
	var sb strings.Builder
	n.writeTo(&sb, "")
	return sb.String()
}

func (n *Node) writeTo(sb *strings.Builder, inheritedNS string) {
	if n == nil {
		return
	}
	sb.WriteByte('<')
	name := n.Local
	sb.WriteString(name)
	ns := n.Space
	effectiveNS := inheritedNS
	if ns != "" && ns != inheritedNS {
		sb.WriteString(` xmlns="`)
		escapeAttr(sb, ns)
		sb.WriteByte('"')
		effectiveNS = ns
	}
	for _, a := range n.Attrs {
		sb.WriteByte(' ')
		sb.WriteString(a.Local)
		sb.WriteString(`="`)
		escapeAttr(sb, a.Value)
		sb.WriteByte('"')
	}
	if len(n.Children) == 0 && n.Text == "" {
		sb.WriteString("/>")
		return
	}
	sb.WriteByte('>')
	if n.Text != "" {
		escapeText(sb, n.Text)
	}
	for _, c := range n.Children {
		c.writeTo(sb, effectiveNS)
	}
	sb.WriteString("</")
	sb.WriteString(name)
	sb.WriteByte('>')
}

// Parse parses a complete stanza XML string into a Node tree.
func Parse(raw string) (*Node, error) {
	dec := xml.NewDecoder(strings.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if se, ok := tok.(xml.StartElement); ok {
			return parseNode(dec, se)
		}
	}
}

func parseNode(dec *xml.Decoder, se xml.StartElement) (*Node, error) {
	n := &Node{Space: se.Name.Space, Local: se.Name.Local}
	for _, a := range se.Attr {
		if a.Name.Local == "xmlns" || a.Name.Space == "xmlns" {
			continue
		}
		if a.Name.Space == "http://www.w3.org/XML/1998/namespace" {
			// Preserve xml:lang style attributes by prefixing the local name prefix back.
			n.Attrs = append(n.Attrs, Attr{Local: "xml:" + a.Name.Local, Value: a.Value})
			continue
		}
		n.Attrs = append(n.Attrs, Attr{Local: a.Name.Local, Value: a.Value})
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return n, nil
			}
			return n, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			ch, err := parseNode(dec, t)
			if err != nil {
				return n, err
			}
			n.Children = append(n.Children, ch)
		case xml.CharData:
			n.Text += string(t)
		case xml.EndElement:
			return n, nil
		}
	}
}

// TokenKind describes the next top-level item read from the stream.
type TokenKind int

const (
	KindStreamOpen TokenKind = iota + 1
	KindStreamClose
	KindStanza
)

type Token struct {
	Kind   TokenKind
	Raw    string
	Attrs  map[string]string
	Stanza *Node
}

// Reader scans an XMPP stream, returning stream open/close tokens and parsed
// top-level stanzas. It tolerates whitespace keepalives between stanzas.
type Reader struct {
	br *bufio.Reader
}

func NewReader(r io.Reader) *Reader {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 32*1024)
	}
	return &Reader{br: br}
}

func (r *Reader) Next() (Token, error) {
	for {
		b, err := r.br.ReadByte()
		if err != nil {
			return Token{}, err
		}
		if b != '<' {
			// Whitespace keepalive or inter-stanza text.
			continue
		}
		if peek, _ := r.br.Peek(3); len(peek) > 0 {
			if len(peek) >= 3 && string(peek) == "!--" {
				r.br.Discard(3)
				if err := skipUntil(r.br, "-->"); err != nil {
					return Token{}, err
				}
				continue
			}
			if len(peek) >= 3 && string(peek[:3]) == "![C" {
				if err := skipUntil(r.br, "]]>"); err != nil {
					return Token{}, err
				}
				continue
			}
			if peek[0] == '?' {
				if err := skipUntil(r.br, "?>"); err != nil {
					return Token{}, err
				}
				continue
			}
			if peek[0] == '!' {
				// DOCTYPE or similar; skip to closing '>'.
				if _, err := readTag(r.br); err != nil {
					return Token{}, err
				}
				continue
			}
		}
		tag, err := readTag(r.br)
		if err != nil {
			return Token{}, err
		}
		if strings.HasPrefix(tag, "/") {
			return Token{Kind: KindStreamClose}, nil
		}
		trimmed := strings.TrimRight(tag, " \t\r\n")
		selfClose := strings.HasSuffix(trimmed, "/")
		if selfClose {
			trimmed = strings.TrimSuffix(trimmed, "/")
		}
		name := leadingName(trimmed)
		rest := strings.TrimSpace(trimmed[len(name):])
		if name == "stream:stream" {
			return Token{Kind: KindStreamOpen, Raw: "<" + tag + ">", Attrs: parseAttrs(rest)}, nil
		}
		raw := "<" + tag + ">"
		if !selfClose {
			depth := 1
			for depth > 0 {
				chunk, err := r.br.ReadString('<')
				if err != nil {
					return Token{}, err
				}
				raw += chunk
				if peek, _ := r.br.Peek(3); len(peek) > 0 {
					if len(peek) >= 3 && string(peek) == "!--" {
						r.br.Discard(3)
						raw += "!--"
						body, err := readUntilString(r.br, "-->")
						if err != nil {
							return Token{}, err
						}
						raw += body
						continue
					}
					if len(peek) >= 3 && string(peek[:3]) == "![C" {
						body, err := readUntilString(r.br, "]]>")
						if err != nil {
							return Token{}, err
						}
						raw += body
						continue
					}
					if peek[0] == '?' {
						body, err := readUntilString(r.br, "?>")
						if err != nil {
							return Token{}, err
						}
						raw += body
						continue
					}
				}
				inner, err := readTag(r.br)
				if err != nil {
					return Token{}, err
				}
				raw += inner + ">"
				it := strings.TrimRight(inner, " \t\r\n")
				if strings.HasPrefix(it, "/") {
					depth--
				} else if !strings.HasSuffix(it, "/") {
					depth++
				}
			}
		}
		node, err := Parse(raw)
		if err != nil {
			return Token{}, fmt.Errorf("parse stanza: %w", err)
		}
		return Token{Kind: KindStanza, Raw: raw, Stanza: node}, nil
	}
}

func leadingName(tag string) string {
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '/' {
			return tag[:i]
		}
	}
	return tag
}

func readTag(br *bufio.Reader) (string, error) {
	var sb strings.Builder
	var quote byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if quote != 0 {
			sb.WriteByte(b)
			if b == quote {
				quote = 0
			}
			continue
		}
		switch b {
		case '\'', '"':
			quote = b
			sb.WriteByte(b)
		case '>':
			return sb.String(), nil
		default:
			sb.WriteByte(b)
		}
	}
}

func skipUntil(br *bufio.Reader, end string) error {
	_, err := readUntilString(br, end)
	return err
}

func readUntilString(br *bufio.Reader, end string) (string, error) {
	var sb strings.Builder
	last := make([]byte, 0, len(end))
	for {
		b, err := br.ReadByte()
		if err != nil {
			return sb.String(), err
		}
		sb.WriteByte(b)
		last = append(last, b)
		if len(last) > len(end) {
			last = last[1:]
		}
		if len(last) == len(end) && string(last) == end {
			return sb.String(), nil
		}
	}
}

// parseAttrs parses XML attribute lists found in the opening stream tag.
func parseAttrs(s string) map[string]string {
	out := map[string]string{}
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && s[i] != '=' && s[i] != ' ' {
			i++
		}
		name := s[start:i]
		for i < len(s) && s[i] != '=' {
			i++
		}
		if i >= len(s) {
			break
		}
		i++ // skip =
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		var quote byte
		if s[i] == '\'' || s[i] == '"' {
			quote = s[i]
			i++
		}
		vstart := i
		for i < len(s) && (quote == 0 && s[i] != ' ' || quote != 0 && s[i] != quote) {
			i++
		}
		val := s[vstart:i]
		if i < len(s) && quote != 0 {
			i++
		}
		if name != "" {
			out[strings.ToLower(name)] = unescapeXML(val)
		}
	}
	return out
}

// EscapeAttr escapes a string for use inside a double-quoted XML attribute.
func EscapeAttr(s string) string {
	var sb strings.Builder
	escapeAttr(&sb, s)
	return sb.String()
}

// EscapeText escapes character data for XML text content.
func EscapeText(s string) string {
	var sb strings.Builder
	escapeText(&sb, s)
	return sb.String()
}

func unescapeXML(s string) string {
	if !strings.Contains(s, "&") {
		return s
	}
	r := strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'", "&amp;", "&")
	return r.Replace(s)
}
