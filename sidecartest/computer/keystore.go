// The key store of a desktop's session: the Secret Service (freedesktop.org's API 0.2) as a program meets it on the
// session bus, with one collection, open until SetCollection says otherwise, and no prompt. It speaks what a client of
// it needs of D-Bus and nothing else: a call it does not know is refused, and kept as a problem for the test to read.

package computer

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"strings"
	"sync"
)

const (
	keyStoreService    = "org.freedesktop.secrets"
	keyStorePath       = "/org/freedesktop/secrets"
	keyStoreCollection = keyStorePath + "/collection/login"
	keyStoreSession    = keyStorePath + "/session/1"
	keyStoreNoObject   = "/"
	// The longest message it reads, far past any secret's.
	keyStoreMessageMaxByteCount = 1024 * 1024
)

// One secret a program keeps in the store.
type KeyStoreItem struct {
	Label      string
	Attributes map[string]string
	Secret     []byte
}

// How the store's one collection stands.
type KeyStoreCollection int

const (
	KeyStoreOpen KeyStoreCollection = iota
	// Locked, its items in no search, as KeePassXC keeps them; other services list them as locked.
	KeyStoreLocked
	// None, as before anyone made one, or in a session that nobody signed in to.
	KeyStoreNone
)

// Answers every connection of its listener until Close.
type KeyStore struct {
	listener net.Listener

	stateLock sync.Mutex
	// how the one collection stands
	collection KeyStoreCollection
	pathItems  map[string]*KeyStoreItem
	made       int
	conns      map[net.Conn]bool
	closed     bool
	problems   []error
}

// Answers the programs that open listener's socket as their session bus.
func ServeKeyStore(listener net.Listener) *KeyStore {
	store := &KeyStore{listener: listener, pathItems: map[string]*KeyStoreItem{}, conns: map[net.Conn]bool{}}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go store.serve(conn)
		}
	}()
	return store
}

// Keeps an item, as a program does, in place of one with the same attributes.
func (self *KeyStore) Put(item *KeyStoreItem) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.putWithLock(item)
}

func (self *KeyStore) putWithLock(item *KeyStoreItem) string {
	for path, held := range self.pathItems {
		if maps.Equal(held.Attributes, item.Attributes) {
			self.pathItems[path] = item
			return path
		}
	}
	self.made += 1
	path := fmt.Sprintf("%s/%d", keyStoreCollection, self.made)
	self.pathItems[path] = item
	return path
}

// Changes how the store's collection stands. What it keeps stays.
func (self *KeyStore) SetCollection(collection KeyStoreCollection) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.collection = collection
}

// What the store holds of the programs whose attributes have these pairs.
func (self *KeyStore) Items(attributes map[string]string) []*KeyStoreItem {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	items := []*KeyStoreItem{}
	for _, item := range self.pathItems {
		if item.has(attributes) {
			items = append(items, item)
		}
	}
	return items
}

func (self *KeyStoreItem) has(attributes map[string]string) bool {
	for name, value := range attributes {
		if held, ok := self.Attributes[name]; !ok || held != value {
			return false
		}
	}
	return true
}

// What a program asked that this store does not answer; nil when nothing did.
func (self *KeyStore) Err() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return errors.Join(self.problems...)
}

// Ends every connection.
func (self *KeyStore) Close() error {
	err := self.listener.Close()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
	for conn := range self.conns {
		conn.Close()
	}
	return err
}

func (self *KeyStore) serve(conn net.Conn) {
	defer conn.Close()
	self.stateLock.Lock()
	closed := self.closed
	self.conns[conn] = true
	self.stateLock.Unlock()
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.conns, conn)
	}()
	if closed {
		return
	}
	in := bufio.NewReader(conn)
	err := busAuth(in, conn, nil)
	for serial := uint32(1); err == nil; serial += 1 {
		var call *busMessage
		if call, err = readBusMessage(in); err == nil {
			_, err = conn.Write(self.answer(call).encode(serial))
		}
	}
	// a program that ends takes its connection with it, whatever it was at
	if ended := (*net.OpError)(nil); errors.As(err, &ended) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.problems = append(self.problems, err)
}

// The handshake before the first message: no files are passed, and the client is who it says where admit, given the user's
// number that it names, allows it. A nil admit allows everyone.
func busAuth(in *bufio.Reader, out io.Writer, admit func(user string) bool) error {
	if first, err := in.ReadByte(); err != nil || first != 0 {
		return errors.Join(err, fmt.Errorf("a bus's client starts with a zero byte, not %d", first))
	}
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return err
		}
		reply := "ERROR"
		switch words := strings.Fields(line); {
		case len(words) == 1 && words[0] == "BEGIN":
			return nil
		case 1 < len(words) && words[0] == "AUTH" && words[1] == "EXTERNAL":
			user, err := hex.DecodeString(strings.Join(words[2:], ""))
			if err != nil || admit != nil && !admit(string(user)) {
				reply = "REJECTED EXTERNAL"
				break
			}
			reply = "OK " + strings.Repeat("0", 31) + "1"
		case 0 < len(words) && (words[0] == "AUTH" || words[0] == "CANCEL"):
			reply = "REJECTED EXTERNAL"
		}
		if _, err := io.WriteString(out, reply+"\r\n"); err != nil {
			return err
		}
	}
}

// The reply to a call.
func (self *KeyStore) answer(call *busMessage) *busMessage {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	reply := &busMessage{kind: busReturn, replySerial: call.serial}
	switch name := call.member + "(" + call.signature + ")"; {
	case name == "Hello()":
		reply.signature, reply.body = "s", []any{":1.1"}
	case name == "NameHasOwner(s)":
		reply.signature, reply.body = "b", []any{call.body[0] == keyStoreService}
	case name == "OpenSession(sv)" && call.body[0] == "plain":
		reply.signature, reply.body = "vo", []any{busVariant{signature: "s", value: ""}, keyStoreSession}
	case name == "Close()" && call.path == keyStoreSession:
	case name == "ReadAlias(s)" && call.body[0] == "default":
		alias := keyStoreCollection
		if self.collection == KeyStoreNone {
			alias = keyStoreNoObject
		}
		reply.signature, reply.body = "o", []any{alias}
	case name == "Get(ss)" && call.path == keyStorePath && call.body[1] == "Collections":
		collections := []any{}
		if self.collection != KeyStoreNone {
			collections = append(collections, keyStoreCollection)
		}
		reply.signature, reply.body = "v", []any{busVariant{signature: "ao", value: collections}}
	case name == "Get(ss)" && call.path == keyStoreCollection && call.body[1] == "Locked":
		reply.signature, reply.body = "v", []any{busVariant{signature: "b", value: self.collection == KeyStoreLocked}}
	case name == "SearchItems(a{ss})":
		found := []any{}
		for path, item := range self.pathItems {
			if self.collection == KeyStoreOpen && item.has(busStrings(call.body[0])) {
				found = append(found, path)
			}
		}
		reply.signature, reply.body = "aoao", []any{found, []any{}}
	case name == "CreateItem(a{sv}(oayays)b)" && call.path == keyStoreCollection && self.collection == KeyStoreOpen:
		item := &KeyStoreItem{Attributes: map[string]string{}, Secret: busBytes(call.body[1].([]any)[2])}
		for _, entry := range call.body[0].([]any) {
			value := entry.([]any)[1].(busVariant)
			switch entry.([]any)[0] {
			case "org.freedesktop.Secret.Item.Label":
				item.Label, _ = value.value.(string)
			case "org.freedesktop.Secret.Item.Attributes":
				if value.signature == "a{ss}" {
					item.Attributes = busStrings(value.value)
				}
			}
		}
		reply.signature, reply.body = "oo", []any{self.putWithLock(item), keyStoreNoObject}
	case name == "GetSecrets(aoo)":
		secrets := []any{}
		for _, path := range call.body[0].([]any) {
			if item := self.pathItems[path.(string)]; item != nil {
				secrets = append(secrets, []any{path, []any{keyStoreSession, []any{}, busList(item.Secret), "application/octet-stream"}})
			}
		}
		reply.signature, reply.body = "a{o(oayays)}", []any{secrets}
	case name == "Delete()" && self.pathItems[call.path] != nil:
		delete(self.pathItems, call.path)
		reply.signature, reply.body = "o", []any{keyStoreNoObject}
	default:
		self.problems = append(self.problems, fmt.Errorf("the key store has no %s at %s", name, call.path))
		reply.kind, reply.errorName = busError, "org.freedesktop.DBus.Error.UnknownMethod"
	}
	return reply
}

// The kinds of message, a flag of a call's, and the header's fields that are read and written (D-Bus Specification,
// "Message Protocol").
const (
	busCall   = 1
	busReturn = 2
	busError  = 3

	busNoReply = 1

	busFieldPath        = 1
	busFieldInterface   = 2
	busFieldMember      = 3
	busFieldErrorName   = 4
	busFieldReplySerial = 5
	busFieldDestination = 6
	busFieldSender      = 7
	busFieldSignature   = 8
)

// A message. Its body's values are Go's of the same width: a string for s, o and g, []any for an array, a struct and a
// dictionary's entry, and a busVariant for v.
type busMessage struct {
	kind          byte
	flags         byte
	serial        uint32
	replySerial   uint32
	path          string
	interfaceName string
	member        string
	errorName     string
	destination   string
	sender        string
	signature     string
	body          []any
}

type busVariant struct {
	signature string
	value     any
}

func busStrings(value any) map[string]string {
	pairs := map[string]string{}
	for _, entry := range value.([]any) {
		pairs[entry.([]any)[0].(string)] = entry.([]any)[1].(string)
	}
	return pairs
}

func busBytes(value any) []byte {
	data := []byte{}
	for _, one := range value.([]any) {
		data = append(data, one.(byte))
	}
	return data
}

func busList(data []byte) []any {
	values := make([]any, len(data))
	for i, one := range data {
		values[i] = one
	}
	return values
}

// The first whole type of a signature, and the rest; both empty for one that does not parse.
func busType(signature string) (string, string) {
	if signature == "" {
		return "", ""
	}
	switch signature[0] {
	case 'a':
		one, rest := busType(signature[1:])
		if one == "" {
			return "", ""
		}
		return "a" + one, rest
	case '(', '{':
		depth := 0
		for i := range len(signature) {
			switch signature[i] {
			case '(', '{':
				depth += 1
			case ')', '}':
				depth -= 1
			}
			if depth == 0 {
				return signature[:i+1], signature[i+1:]
			}
		}
		return "", ""
	}
	return signature[:1], signature[1:]
}

// What a type's values start at a multiple of.
func busAlignment(one string) int {
	switch one[0] {
	case 'y', 'g', 'v':
		return 1
	case '(', '{':
		return 8
	}
	return 4
}

func readBusMessage(in io.Reader) (*busMessage, error) {
	head := make([]byte, 16)
	if _, err := io.ReadFull(in, head); err != nil {
		return nil, err
	}
	bodyLength, fieldsLength := binary.LittleEndian.Uint32(head[4:]), binary.LittleEndian.Uint32(head[12:])
	if head[0] != 'l' || keyStoreMessageMaxByteCount < bodyLength || keyStoreMessageMaxByteCount < fieldsLength {
		return nil, fmt.Errorf("a message the key store does not read: % x", head)
	}
	bodyAt := (16 + int(fieldsLength) + 7) / 8 * 8
	data := append(head, make([]byte, bodyAt+int(bodyLength)-16)...)
	if _, err := io.ReadFull(in, data[16:]); err != nil {
		return nil, err
	}
	message := &busMessage{kind: data[1], flags: data[2], serial: binary.LittleEndian.Uint32(data[8:])}
	fields := &busReader{data: data[:16+fieldsLength], at: 12}
	for _, field := range fields.values("a(yv)") {
		for _, pair := range field.([]any) {
			value := pair.([]any)[1].(busVariant).value
			switch pair.([]any)[0] {
			case byte(busFieldPath):
				message.path, _ = value.(string)
			case byte(busFieldInterface):
				message.interfaceName, _ = value.(string)
			case byte(busFieldMember):
				message.member, _ = value.(string)
			case byte(busFieldErrorName):
				message.errorName, _ = value.(string)
			case byte(busFieldReplySerial):
				message.replySerial, _ = value.(uint32)
			case byte(busFieldDestination):
				message.destination, _ = value.(string)
			case byte(busFieldSender):
				message.sender, _ = value.(string)
			case byte(busFieldSignature):
				message.signature, _ = value.(string)
			}
		}
	}
	body := &busReader{data: data[bodyAt:]}
	message.body = body.values(message.signature)
	if err := errors.Join(fields.err, body.err); err != nil {
		return nil, err
	}
	return message, nil
}

// Reads a message's values, each at its alignment. The first that does not fit ends it, with err.
type busReader struct {
	data []byte
	at   int
	err  error
}

func (self *busReader) next(count int) []byte {
	if self.err != nil || count < 0 || len(self.data)-self.at < count {
		if self.err == nil {
			self.err = errors.New("a message that ends early")
		}
		return nil
	}
	self.at += count
	return self.data[self.at-count : self.at]
}

func (self *busReader) align(to int) {
	self.next((to - self.at%to) % to)
}

func (self *busReader) length() int {
	self.align(4)
	if data := self.next(4); data != nil {
		return int(binary.LittleEndian.Uint32(data))
	}
	return 0
}

func (self *busReader) values(signature string) []any {
	values := []any{}
	for signature != "" && self.err == nil {
		one, rest := busType(signature)
		if one == "" {
			self.err = fmt.Errorf("the signature %q", signature)
			break
		}
		values, signature = append(values, self.value(one)), rest
	}
	return values
}

func (self *busReader) value(one string) any {
	self.align(busAlignment(one))
	switch one[0] {
	case 'y':
		if data := self.next(1); data != nil {
			return data[0]
		}
		return byte(0)
	case 'b':
		return self.length() != 0
	case 'u':
		return uint32(self.length())
	case 's', 'o':
		value := string(self.next(self.length()))
		self.next(1)
		return value
	case 'g':
		value := string(self.next(int(self.value("y").(byte))))
		self.next(1)
		return value
	case 'v':
		signature := self.value("g").(string)
		if value := self.values(signature); len(value) == 1 {
			return busVariant{signature: signature, value: value[0]}
		}
		if self.err == nil {
			self.err = fmt.Errorf("a variant of %q", signature)
		}
		return busVariant{}
	case 'a':
		values, length := []any{}, self.length()
		self.align(busAlignment(one[1:]))
		for end := self.at + length; self.err == nil && self.at < end; {
			values = append(values, self.value(one[1:]))
		}
		return values
	case '(', '{':
		return self.values(one[1 : len(one)-1])
	}
	self.err = fmt.Errorf("the type %q", one)
	return nil
}

func (self *busMessage) encode(serial uint32) []byte {
	body := &busWriter{}
	body.values(self.signature, self.body)
	fields := []any{}
	if self.replySerial != 0 {
		fields = append(fields, []any{byte(busFieldReplySerial), busVariant{signature: "u", value: self.replySerial}})
	}
	for _, field := range []struct {
		code      byte
		signature string
		value     string
	}{
		{busFieldPath, "o", self.path}, {busFieldInterface, "s", self.interfaceName}, {busFieldMember, "s", self.member},
		{busFieldErrorName, "s", self.errorName}, {busFieldDestination, "s", self.destination}, {busFieldSender, "s", self.sender},
		{busFieldSignature, "g", self.signature},
	} {
		if field.value != "" {
			fields = append(fields, []any{field.code, busVariant{signature: field.signature, value: field.value}})
		}
	}
	message := &busWriter{data: []byte{'l', self.kind, self.flags, 1}}
	message.values("uua(yv)", []any{uint32(len(body.data)), serial, fields})
	message.align(8)
	return append(message.data, body.data...)
}

// Writes values as busReader reads them.
type busWriter struct {
	data []byte
}

func (self *busWriter) align(to int) {
	for len(self.data)%to != 0 {
		self.data = append(self.data, 0)
	}
}

func (self *busWriter) values(signature string, values []any) {
	for _, value := range values {
		one, rest := busType(signature)
		self.value(one, value)
		signature = rest
	}
}

func (self *busWriter) value(one string, value any) {
	self.align(busAlignment(one))
	switch one[0] {
	case 'y':
		self.data = append(self.data, value.(byte))
	case 'b':
		on := uint32(0)
		if value.(bool) {
			on = 1
		}
		self.data = binary.LittleEndian.AppendUint32(self.data, on)
	case 'u':
		self.data = binary.LittleEndian.AppendUint32(self.data, value.(uint32))
	case 's', 'o':
		self.data = binary.LittleEndian.AppendUint32(self.data, uint32(len(value.(string))))
		self.data = append(append(self.data, value.(string)...), 0)
	case 'g':
		self.data = append(append(append(self.data, byte(len(value.(string)))), value.(string)...), 0)
	case 'v':
		variant := value.(busVariant)
		self.value("g", variant.signature)
		self.value(variant.signature, variant.value)
	case 'a':
		at := len(self.data)
		self.data = append(self.data, 0, 0, 0, 0)
		self.align(busAlignment(one[1:]))
		start := len(self.data)
		for _, element := range value.([]any) {
			self.value(one[1:], element)
		}
		binary.LittleEndian.PutUint32(self.data[at:], uint32(len(self.data)-start))
	case '(', '{':
		self.values(one[1:len(one)-1], value.([]any))
	}
}
