// OFAC's SDN list in its classic XML (DESIGN-COMPUTE §21.5's Screening the payee, D-SRCH-11; SRCH-M13-05): the sdnList
// document OFAC's Sanctions List Service publishes as SDN.XML, whose sdnEntry elements each hold an idList of id
// elements, each with an idType and an idNumber. A digital currency address is an id whose idType reads "Digital
// Currency Address - <chain>" (XBT, ETH, USDT, USDC, TRX, ARB, BSC, ...), its idNumber the address as that chain writes
// it. Every such id is read whatever its chain label, since an EVM address is one key on every chain:
//
//	0x and 40 hex digits, either case   the address itself, as every EVM chain writes it
//	T and 33 base58 characters          Tron's base58check form: 0x41, then the same 20 bytes the key's EVM address
//	                                    holds (both are the last 20 bytes of the Keccak-256 of its public key), so the
//	                                    key that holds the listed Tron address receives on Base at those bytes too
//	anything else                       another chain's form (Bitcoin's, Litecoin's, Monero's, Solana's, ...), whose
//	                                    key is no EVM key's: skipped and counted
//
// An id in the first form that does not parse (another length, a digit not hex), or in the second that decodes to 25
// bytes but fails its 0x41 prefix or its checksum, is malformed: skipped and counted. An address listed twice is taken
// once. Elements are matched by their local names alone, so whichever namespace the service publishes the document
// under does not matter, and elements the parser does not read are passed over. The decoder streams: the document is
// never held, only the addresses, at most ListAddressMaxCount of them, and encoding/xml expands no entity a document
// defines, so no body can grow past the fetch's byte bound. An error names what failed, never a byte of the body.

package searchsigner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The document's elements, by local name, and the idType prefix of a digital currency address: identifiers of OFAC's
// format.
const (
	searchListOfacRoot      = "sdnList"
	searchListOfacEntry     = "sdnEntry"
	searchListOfacIdList    = "idList"
	searchListOfacId        = "id"
	searchListOfacIdType    = "idType"
	searchListOfacIdNumber  = "idNumber"
	searchListOfacAddressId = "digital currency address"
)

// Tron's address form: base58check of its version byte, 0x41, and 20 bytes, 25 bytes in all, written in 34 characters
// starting T; Bitcoin's base58 alphabet. Identifiers of the format.
const (
	searchListTronVersion        = 0x41
	searchListTronByteCount      = 25
	searchListTronLength         = 34
	searchListTronLead           = 'T'
	searchListBase58Alphabet     = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	searchListChecksumByteCount  = 4
	searchListEvmAddressHexCount = 40
)

// What an id's number came to.
type searchListAddressForm int

const (
	searchListFormAddress searchListAddressForm = iota
	searchListFormMalformed
	searchListFormOther
)

// The address an id's number holds, or why it holds none.
func searchListAddressOf(idNumber string) (sidecar.WebSearchAddress, searchListAddressForm) {
	var address sidecar.WebSearchAddress
	value := strings.TrimSpace(idNumber)
	if digits, ok := strings.CutPrefix(value, "0x"); ok || strings.HasPrefix(value, "0X") {
		if !ok {
			digits = value[2:]
		}
		if len(digits) != searchListEvmAddressHexCount {
			return address, searchListFormMalformed
		}
		if _, err := hex.Decode(address[:], []byte(digits)); err != nil {
			return address, searchListFormMalformed
		}
		return address, searchListFormAddress
	}
	if len(value) == searchListTronLength && value[0] == searchListTronLead {
		decoded, ok := searchListBase58Decode(value)
		if !ok || len(decoded) != searchListTronByteCount {
			// base58 of another length: another chain's form that happens to start T
			return address, searchListFormOther
		}
		payload, checksum := decoded[:len(decoded)-searchListChecksumByteCount], decoded[len(decoded)-searchListChecksumByteCount:]
		first := sha256.Sum256(payload)
		second := sha256.Sum256(first[:])
		if payload[0] != searchListTronVersion || string(second[:searchListChecksumByteCount]) != string(checksum) {
			return address, searchListFormMalformed
		}
		copy(address[:], payload[1:])
		return address, searchListFormAddress
	}
	return address, searchListFormOther
}

// value's bytes in Bitcoin's base58, each leading 1 a leading zero byte; false where a character is not of the
// alphabet.
func searchListBase58Decode(value string) ([]byte, bool) {
	number := new(big.Int)
	radix := big.NewInt(int64(len(searchListBase58Alphabet)))
	leadingZeros := 0
	for i := 0; i < len(value); i++ {
		digit := strings.IndexByte(searchListBase58Alphabet, value[i])
		if digit < 0 {
			return nil, false
		}
		if digit == 0 && leadingZeros == i {
			leadingZeros += 1
		}
		number.Mul(number, radix)
		number.Add(number, big.NewInt(int64(digit)))
	}
	return append(make([]byte, leadingZeros), number.Bytes()...), true
}

// One id as the document gives it.
type searchListOfacIdText struct {
	idType   strings.Builder
	idNumber strings.Builder
}

// The addresses an SDN document lists (see the file header): ErrSearchListFormat for a body that is not an sdnList
// document, ErrSearchListRefused past ListAddressMaxCount addresses.
func parseSearchListOfacSdn(reader io.Reader, settings *SearchSignerSettings) (*SearchListFetch, error) {
	decoder := xml.NewDecoder(reader)
	decoder.Strict = true
	fetch := &SearchListFetch{Addresses: []sidecar.WebSearchAddress{}}
	seen := map[sidecar.WebSearchAddress]bool{}
	// the open elements' local names, root first
	path := []string{}
	var id *searchListOfacIdText
	rootSeen := false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// never the decoder's text, which may quote the body
			return nil, fmt.Errorf("%w: not well-formed XML", ErrSearchListFormat)
		}
		switch element := token.(type) {
		case xml.StartElement:
			if len(path) == 0 {
				if element.Name.Local != searchListOfacRoot || rootSeen {
					return nil, fmt.Errorf("%w: not an sdnList document", ErrSearchListFormat)
				}
				rootSeen = true
			}
			path = append(path, element.Name.Local)
			if len(path) == 4 && path[1] == searchListOfacEntry && path[2] == searchListOfacIdList && path[3] == searchListOfacId {
				id = &searchListOfacIdText{}
			}
		case xml.EndElement:
			if id != nil && len(path) == 4 {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(id.idType.String())), searchListOfacAddressId) {
					address, form := searchListAddressOf(id.idNumber.String())
					switch form {
					case searchListFormMalformed:
						fetch.MalformedCount += 1
					case searchListFormOther:
						fetch.OtherFormCount += 1
					case searchListFormAddress:
						if !seen[address] {
							if settings.ListAddressMaxCount <= len(fetch.Addresses) {
								return nil, fmt.Errorf("%w: past %d addresses", ErrSearchListRefused, settings.ListAddressMaxCount)
							}
							seen[address] = true
							fetch.Addresses = append(fetch.Addresses, address)
						}
					}
				}
				id = nil
			}
			path = path[:len(path)-1]
		case xml.CharData:
			if id != nil && len(path) == 5 {
				switch path[4] {
				case searchListOfacIdType:
					id.idType.Write(element)
				case searchListOfacIdNumber:
					id.idNumber.Write(element)
				}
			}
		}
	}
	if !rootSeen {
		return nil, fmt.Errorf("%w: no sdnList document", ErrSearchListFormat)
	}
	return fetch, nil
}
