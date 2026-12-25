package f2

// Z4's templates and Z6's exact commands: every offset of a command record is a function of public lengths,
// so a template is a literal octet or the local set at each position, and the circuit only compares.

// A position of a template: Literal's octet where Local is false, any octet of the local set where it is
// true.
type TemplateOctet struct {
	Local   bool
	Literal byte
}

// The template of a literal command.
func LiteralTemplate(literal string) []TemplateOctet {
	template := make([]TemplateOctet, len(literal))
	for i := range template {
		template[i] = TemplateOctet{Literal: literal[i]}
	}
	return template
}

// Asserts content fits the template: literal positions are linear constraints, local positions a set's
// indicator each. A template of another length makes the circuit unsatisfiable.
func AssertTemplate(builder Builder, content []Octet, template []TemplateOctet, local func(byte) bool) {
	if len(content) != len(template) {
		AssertBitZero(builder, PublicBit(true))
		return
	}
	localSet := NewOctetSet(local)
	for i, position := range template {
		if position.Local {
			AssertBitOne(builder, DecodeOctet(builder, content[i]).InSet(builder, localSet))
		} else {
			AssertOctetsEqual(builder, content[i:i+1], []byte{position.Literal})
		}
	}
}
