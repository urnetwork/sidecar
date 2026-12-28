package filedoc

// Tools is the package as Sidecar's core asks for it: names of kinds and bytes, and no open files between two calls. The
// core can't import a package below it, so whoever makes a Sidecar hands Tools to it (sidecar.FileDocuments).
type Tools struct{ limits *Limits }

// nil takes the limits of this device.
func NewTools(limits *Limits) *Tools {
	if limits == nil {
		limits = DefaultLimits()
	}
	return &Tools{limits: limits}
}

func (self *Tools) KindOf(name string, content []byte) (kind string) {
	defer func() {
		if fault := recover(); fault != nil {
			mended(fault)
			kind = string(KindOther)
		}
	}()
	return string(KindOf(name, content))
}

func (self *Tools) Apply(name string, content []byte, steps []byte) (changed []byte, err error) {
	defer mend(&err)
	file, err := Open(name, content, self.limits)
	if err != nil {
		return nil, err
	}
	if err := Replay(file, steps, self.limits); err != nil {
		return nil, err
	}
	return file.Content()
}

func (self *Tools) Merge(name string, base []byte, steps []byte, theirs []byte) ([]byte, bool) {
	return Merge(name, base, steps, theirs, self.limits)
}

func (self *Tools) Text(name string, content []byte) (text string, ok bool, err error) {
	defer mend(&err)
	if KindOf(name, content) == KindPicture {
		return "", false, nil
	}
	file, err := Open(name, content, self.limits)
	if err != nil {
		return "", false, err
	}
	return Text(file)
}

func (self *Tools) WithText(name string, content []byte, text string) (changed []byte, err error) {
	defer mend(&err)
	file, err := Open(name, content, self.limits)
	if err != nil {
		return nil, err
	}
	if err := WithText(file, text); err != nil {
		return nil, err
	}
	return file.Content()
}

func (self *Tools) WithoutLocation(content []byte) (changed []byte, hadLocation bool) {
	defer func() {
		if fault := recover(); fault != nil {
			mended(fault)
			changed, hadLocation = content, false
		}
	}()
	return WithoutLocation(content)
}
