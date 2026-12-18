// Package xmlstream reads and writes the XMPP-style XML stream used by
// Output Messenger: an open-ended <stream:stream> root with sibling stanzas,
// restarted after STARTTLS and SASL authentication.
package xmlstream

import (
	"bufio"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	MaxStanzaSize = 1 << 20  // 1 MiB max complete stanza size
	MaxTagSize    = 64 << 10 // 64 KiB max open-tag, comment, CDATA, PI, or DOCTYPE size
	MaxSkipBytes  = 64 << 10 // 64 KiB max consecutive whitespace/comments/PIs skipped before a stanza
	MaxDepth      = 64       // max XML element nesting depth
)

var (
	ErrStanzaTooLarge     = errors.New("xmlstream: stanza exceeds max size")
	ErrTagTooLarge        = errors.New("xmlstream: tag or directive exceeds max size")
	ErrSkipLimitExceeded  = errors.New("xmlstream: excessive whitespace or comments between stanzas")
	ErrMaxDepth           = errors.New("xmlstream: nesting depth exceeds limit")
	ErrInvalidStream      = errors.New("xmlstream: invalid stream syntax")
	ErrDuplicateAttr      = errors.New("xmlstream: duplicate attribute")
	ErrIllegalControlChar = errors.New("xmlstream: illegal XML 1.0 control character")
)

// Node is a compact DOM representation of a stanza. Space is the resolved XML
// namespace URI (empty for elements in no namespace or inherited from the
// stream's default jabber:client namespace).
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

// Set replaces an existing attribute (removing any case-insensitive duplicates)
// or appends it.
func (n *Node) Set(local, value string) *Node {
	found := -1
	out := n.Attrs[:0]
	for _, a := range n.Attrs {
		if strings.EqualFold(a.Local, local) {
			if found < 0 {
				a.Local = local
				a.Value = value
				found = len(out)
				out = append(out, a)
			}
			continue
		}
		out = append(out, a)
	}
	n.Attrs = out
	if found < 0 {
		n.Attrs = append(n.Attrs, Attr{Local: local, Value: value})
	}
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
		n.Set(kv[i], kv[i+1])
	}
	return n
}

// NewNS builds an element with an explicit XML namespace.
func NewNS(local, space string, kv ...string) *Node {
	n := New(local, kv...)
	n.Space = space
	return n
}

// isValidXMLChar reports whether r is legal in XML 1.0 (Fifth Edition).
func isValidXMLChar(r rune) bool {
	return r == 0x09 || r == 0x0A || r == 0x0D ||
		(r >= 0x20 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0xFFFD) ||
		(r >= 0x10000 && r <= 0x10FFFF)
}

func isIllegalControlByte(b byte) bool {
	return b < 0x20 && b != '\t' && b != '\n' && b != '\r'
}

func isXMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func escapeAttr(sb *strings.Builder, s string) {
	for _, r := range s {
		if !isValidXMLChar(r) {
			continue
		}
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
		if !isValidXMLChar(r) {
			continue
		}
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

// Serialize renders the node as XML.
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
	if ns != inheritedNS {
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
	if len(raw) > MaxStanzaSize {
		return nil, ErrStanzaTooLarge
	}
	for _, r := range raw {
		if r == utf8.RuneError {
			continue
		}
		if !isValidXMLChar(r) {
			return nil, ErrIllegalControlChar
		}
	}
	dec := xml.NewDecoder(strings.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if se, ok := tok.(xml.StartElement); ok {
			return parseNode(dec, se, 1)
		}
	}
}

func parseNode(dec *xml.Decoder, se xml.StartElement, depth int) (*Node, error) {
	if depth > MaxDepth {
		return nil, ErrMaxDepth
	}
	n := &Node{Space: se.Name.Space, Local: se.Name.Local}
	seen := make(map[string]struct{}, len(se.Attr))
	for _, a := range se.Attr {
		if a.Name.Local == "xmlns" || a.Name.Space == "xmlns" {
			continue
		}
		local := a.Name.Local
		if a.Name.Space == "http://www.w3.org/XML/1998/namespace" {
			local = "xml:" + a.Name.Local
		}
		key := strings.ToLower(local)
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateAttr, local)
		}
		seen[key] = struct{}{}
		for _, r := range a.Value {
			if !isValidXMLChar(r) {
				return nil, ErrIllegalControlChar
			}
		}
		n.Attrs = append(n.Attrs, Attr{Local: local, Value: a.Value})
	}
	var textBuf strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			var synErr *xml.SyntaxError
			if errors.As(err, &synErr) && strings.Contains(synErr.Msg, "unexpected EOF") {
				return nil, fmt.Errorf("%w: %v", io.ErrUnexpectedEOF, err)
			}
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			ch, err := parseNode(dec, t, depth+1)
			if err != nil {
				return nil, err
			}
			n.Children = append(n.Children, ch)
		case xml.CharData:
			for _, r := range string(t) {
				if !isValidXMLChar(r) {
					return nil, ErrIllegalControlChar
				}
			}
			textBuf.Write(t)
		case xml.EndElement:
			n.Text = textBuf.String()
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
// top-level stanzas. It tolerates XML whitespace keepalives between stanzas
// and rejects non-XML binary prefixes.
type Reader struct {
	br        *bufio.Reader
	streamTag string
}

func NewReader(r io.Reader) *Reader {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 32*1024)
	}
	return &Reader{br: br}
}

func (r *Reader) Next() (Token, error) {
	skipped := 0
	for {
		b, err := r.br.ReadByte()
		if err != nil {
			return Token{}, err
		}
		if isXMLSpace(b) {
			skipped++
			if skipped > MaxSkipBytes {
				return Token{}, ErrSkipLimitExceeded
			}
			continue
		}
		if b != '<' {
			return Token{}, fmt.Errorf("%w: unexpected byte 0x%02x before '<'", ErrInvalidStream, b)
		}

		// Inspect only 1 byte first so short tags like <a> never stall on Peek(3).
		first, err := r.br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return Token{}, io.ErrUnexpectedEOF
			}
			return Token{}, err
		}
		if isIllegalControlByte(first) {
			return Token{}, ErrIllegalControlChar
		}
		if first == '?' {
			rem := MaxSkipBytes - skipped - 2
			if rem <= 0 {
				return Token{}, ErrSkipLimitExceeded
			}
			limit := minInt(MaxTagSize, rem)
			body, err := readUntilString(r.br, "?>", limit)
			if err != nil {
				if errors.Is(err, ErrTagTooLarge) && rem < MaxTagSize {
					return Token{}, ErrSkipLimitExceeded
				}
				return Token{}, wrapEOF(err)
			}
			skipped += 2 + len(body)
			continue
		}
		if first == '!' {
			rem := MaxSkipBytes - skipped - 2
			if rem <= 0 {
				return Token{}, ErrSkipLimitExceeded
			}
			limit := minInt(MaxTagSize, rem)
			consumed, err := skipBangConstruct(r.br, limit)
			if err != nil {
				if errors.Is(err, ErrTagTooLarge) && rem < MaxTagSize {
					return Token{}, ErrSkipLimitExceeded
				}
				return Token{}, wrapEOF(err)
			}
			skipped += 2 + consumed
			continue
		}

		tag, err := readTagAfterFirst(r.br, first, MaxTagSize)
		if err != nil {
			return Token{}, wrapEOF(err)
		}
		if strings.HasPrefix(tag, "/") {
			closeName := strings.TrimSpace(tag[1:])
			expected := r.streamTag
			if expected == "" {
				expected = "stream:stream"
			}
			if closeName == expected || closeName == "stream:stream" {
				return Token{Kind: KindStreamClose}, nil
			}
			return Token{}, fmt.Errorf("%w: unexpected closing tag </%s>", ErrInvalidStream, closeName)
		}
		trimmed := strings.TrimRight(tag, " \t\r\n")
		selfClose := strings.HasSuffix(trimmed, "/")
		if selfClose {
			trimmed = strings.TrimSuffix(trimmed, "/")
		}
		name := leadingName(trimmed)
		if name == "" {
			return Token{}, fmt.Errorf("%w: empty tag name", ErrInvalidStream)
		}
		rest := strings.TrimSpace(trimmed[len(name):])
		if name == "stream:stream" || strings.HasSuffix(name, ":stream") {
			r.streamTag = name
			return Token{Kind: KindStreamOpen, Raw: "<" + tag + ">", Attrs: parseAttrs(rest)}, nil
		}

		var raw strings.Builder
		raw.Grow(len(tag) + 2)
		raw.WriteByte('<')
		raw.WriteString(tag)
		raw.WriteByte('>')
		if raw.Len() > MaxStanzaSize {
			return Token{}, ErrStanzaTooLarge
		}

		if !selfClose {
			depth := 1
			for depth > 0 {
				rem := MaxStanzaSize - raw.Len()
				if rem <= 0 {
					return Token{}, ErrStanzaTooLarge
				}
				if err := readUntilByteInto(r.br, '<', rem, &raw); err != nil {
					return Token{}, wrapEOF(err)
				}
				nf, err := r.br.ReadByte()
				if err != nil {
					return Token{}, wrapEOF(err)
				}
				if isIllegalControlByte(nf) {
					return Token{}, ErrIllegalControlChar
				}
				if nf == '?' {
					raw.WriteByte('?')
					limit := minInt(MaxTagSize, MaxStanzaSize-raw.Len())
					body, err := readUntilString(r.br, "?>", limit)
					if err != nil {
						return Token{}, wrapEOF(err)
					}
					raw.WriteString(body)
					continue
				}
				if nf == '!' {
					limit := minInt(MaxTagSize, MaxStanzaSize-raw.Len())
					body, err := readInnerBang(r.br, limit)
					if err != nil {
						return Token{}, wrapEOF(err)
					}
					raw.WriteByte('!')
					raw.WriteString(body)
					continue
				}

				limit := minInt(MaxTagSize, MaxStanzaSize-raw.Len())
				inner, err := readTagAfterFirst(r.br, nf, limit)
				if err != nil {
					return Token{}, wrapEOF(err)
				}
				if raw.Len()+len(inner)+1 > MaxStanzaSize {
					return Token{}, ErrStanzaTooLarge
				}
				raw.WriteString(inner)
				raw.WriteByte('>')
				it := strings.TrimRight(inner, " \t\r\n")
				if strings.HasPrefix(it, "/") {
					depth--
				} else if !strings.HasSuffix(it, "/") {
					depth++
					if depth > MaxDepth {
						return Token{}, ErrMaxDepth
					}
				}
			}
		}

		rawStr := raw.String()
		node, err := Parse(rawStr)
		if err != nil {
			return Token{}, fmt.Errorf("parse stanza: %w", err)
		}
		return Token{Kind: KindStanza, Raw: rawStr, Stanza: node}, nil
	}
}

func wrapEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// skipBangConstruct consumes a top-level comment (<!--...-->), CDATA (<![CDATA[...]]>),
// or DOCTYPE/declaration (<!DOCTYPE ... [...]>), bounded by maxBytes.
func skipBangConstruct(br *bufio.Reader, maxBytes int) (int, error) {
	if maxBytes <= 0 {
		return 0, ErrTagTooLarge
	}
	b, err := br.ReadByte()
	if err != nil {
		return 0, err
	}
	if isIllegalControlByte(b) {
		return 1, ErrIllegalControlChar
	}
	if b == '-' {
		if maxBytes < 2 {
			return 1, ErrTagTooLarge
		}
		b2, err := br.ReadByte()
		if err != nil {
			return 1, err
		}
		if b2 != '-' {
			return 2, fmt.Errorf("%w: malformed comment", ErrInvalidStream)
		}
		rest, err := readUntilString(br, "-->", maxBytes-2)
		return 2 + len(rest), err
	}
	if b == '[' {
		rest, err := readUntilString(br, "]]>", maxBytes-1)
		return 1 + len(rest), err
	}
	return skipDirective(br, b, maxBytes)
}

// readInnerBang reads a comment or CDATA inside a stanza (after "<!" has been read).
// DOCTYPE and other directives are rejected inside stanzas.
func readInnerBang(br *bufio.Reader, maxBytes int) (string, error) {
	if maxBytes <= 2 {
		return "", ErrTagTooLarge
	}
	b, err := br.ReadByte()
	if err != nil {
		return "", err
	}
	if isIllegalControlByte(b) {
		return "", ErrIllegalControlChar
	}
	if b == '-' {
		b2, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if b2 != '-' {
			return "", fmt.Errorf("%w: malformed comment", ErrInvalidStream)
		}
		rest, err := readUntilString(br, "-->", maxBytes-2)
		if err != nil {
			return "", err
		}
		return "--" + rest, nil
	}
	if b == '[' {
		// Expect CDATA[
		var prefix [6]byte
		if _, err := io.ReadFull(br, prefix[:]); err != nil {
			return "", err
		}
		if string(prefix[:]) != "CDATA[" {
			return "", fmt.Errorf("%w: unsupported <![... construct", ErrInvalidStream)
		}
		rest, err := readUntilString(br, "]]>", maxBytes-7)
		if err != nil {
			return "", err
		}
		return "[CDATA[" + rest, nil
	}
	return "", fmt.Errorf("%w: directive not allowed inside stanza", ErrInvalidStream)
}

// skipDirective skips <!DOCTYPE ... [...]> or similar top-level declarations,
// handling quoted strings and [...] internal subsets cleanly.
func skipDirective(br *bufio.Reader, first byte, maxBytes int) (int, error) {
	var quote byte
	bracketDepth := 0
	count := 1
	handle := func(b byte) (done bool, err error) {
		if isIllegalControlByte(b) {
			return false, ErrIllegalControlChar
		}
		if quote != 0 {
			if b == quote {
				quote = 0
			}
			return false, nil
		}
		switch b {
		case '\'', '"':
			quote = b
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		case '>':
			if bracketDepth == 0 {
				return true, nil
			}
		}
		return false, nil
	}
	if done, err := handle(first); err != nil || done {
		return count, err
	}
	for {
		if count >= maxBytes {
			return count, ErrTagTooLarge
		}
		b, err := br.ReadByte()
		if err != nil {
			return count, err
		}
		count++
		if done, err := handle(b); err != nil || done {
			return count, err
		}
	}
}

func leadingName(tag string) string {
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		if isXMLSpace(c) || c == '/' {
			return tag[:i]
		}
	}
	return tag
}

func readTagAfterFirst(br *bufio.Reader, first byte, maxBytes int) (string, error) {
	if maxBytes <= 0 {
		return "", ErrTagTooLarge
	}
	if first == '>' {
		return "", nil
	}
	var sb strings.Builder
	var quote byte
	if first == '\'' || first == '"' {
		quote = first
	}
	sb.WriteByte(first)
	for {
		if sb.Len() >= maxBytes {
			return "", ErrTagTooLarge
		}
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if isIllegalControlByte(b) {
			return "", ErrIllegalControlChar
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

func readUntilByteInto(br *bufio.Reader, delim byte, maxBytes int, sb *strings.Builder) error {
	count := 0
	for {
		if count >= maxBytes {
			return ErrStanzaTooLarge
		}
		b, err := br.ReadByte()
		if err != nil {
			return err
		}
		if isIllegalControlByte(b) {
			return ErrIllegalControlChar
		}
		sb.WriteByte(b)
		count++
		if b == delim {
			return nil
		}
	}
}

func readUntilString(br *bufio.Reader, end string, maxBytes int) (string, error) {
	if maxBytes <= 0 {
		return "", ErrTagTooLarge
	}
	var sb strings.Builder
	last := make([]byte, 0, len(end))
	for {
		if sb.Len() >= maxBytes {
			return "", ErrTagTooLarge
		}
		b, err := br.ReadByte()
		if err != nil {
			return sb.String(), err
		}
		if isIllegalControlByte(b) {
			return "", ErrIllegalControlChar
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
		for i < len(s) && isXMLSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && s[i] != '=' && !isXMLSpace(s[i]) {
			i++
		}
		name := s[start:i]
		for i < len(s) && isXMLSpace(s[i]) {
			i++
		}
		if i >= len(s) || s[i] != '=' {
			// Skip malformed token without '='.
			for i < len(s) && !isXMLSpace(s[i]) {
				i++
			}
			continue
		}
		i++ // skip '='
		for i < len(s) && isXMLSpace(s[i]) {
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
		for i < len(s) && ((quote == 0 && !isXMLSpace(s[i])) || (quote != 0 && s[i] != quote)) {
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
	if !strings.ContainsRune(s, '&') {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != '&' {
			sb.WriteByte(s[i])
			i++
			continue
		}
		semi := strings.IndexByte(s[i+1:], ';')
		if semi < 0 {
			sb.WriteByte('&')
			i++
			continue
		}
		entity := s[i+1 : i+1+semi]
		replaced := false
		switch entity {
		case "lt":
			sb.WriteByte('<')
			replaced = true
		case "gt":
			sb.WriteByte('>')
			replaced = true
		case "quot":
			sb.WriteByte('"')
			replaced = true
		case "apos":
			sb.WriteByte('\'')
			replaced = true
		case "amp":
			sb.WriteByte('&')
			replaced = true
		default:
			if len(entity) > 1 && entity[0] == '#' {
				var code uint64
				var err error
				if entity[1] == 'x' || entity[1] == 'X' {
					code, err = strconv.ParseUint(entity[2:], 16, 32)
				} else {
					code, err = strconv.ParseUint(entity[1:], 10, 32)
				}
				if err == nil && isValidXMLChar(rune(code)) {
					sb.WriteRune(rune(code))
					replaced = true
				}
			}
		}
		if replaced {
			i += semi + 2
		} else {
			sb.WriteByte('&')
			i++
		}
	}
	return sb.String()
}
