package bash

import (
	"context"
	"errors"

	"mvdan.cc/sh/v3/interp"
)

// What a command does, for those whose --help the real one lacks, or that ours refuses as it does.
var commandTexts = map[string]string{
	"cal": `cal [option]... [[month] year]
    A month's calendar, or a year's.
  -3        the month before and after too
  -m month  this month
  -y        the whole year
`,
	"file": `file [option]... file...
    What kind of file each is, by what it holds.
  -b  without the file's name
  -i  as a MIME type
`,
	"gunzip": `gunzip [option]... [file]...
    Unpacks files that end in .gz, in the place of the packed ones.
  -c  to standard output, and leaves the files
  -k  keeps the packed files
`,
	"gzip": `gzip [option]... [file]...
    Packs files, in the place of the plain ones, or standard input.
  -c  to standard output, and leaves the files
  -d  unpacks, as gunzip does
  -k  keeps the plain files
  -l  lists what packed files hold
  -r  goes into folders
  -1  quickest, up to -9 for smallest
`,
	"hd": `hd [option]... [file]...
    Bytes in hexadecimal, with their text beside them.
  -n length  only so many bytes
  -s offset  after so many bytes
`,
	"hexdump": `hexdump [option]... [file]...
    Bytes in hexadecimal.
  -C         one by one, with their text beside them
  -n length  only so many bytes
  -s offset  after so many bytes
  -v         also lines that repeat the one before
`,
	"hostname": `hostname
    The name that this shell gives its computer. It can't be changed here.
`,
	"ncal": `ncal [option]... [[month] year]
    A calendar with the weeks side by side.
  -3        the month before and after too
  -m month  this month
  -w        with the numbers of the weeks
  -y        the whole year
`,
	"rev": `rev [option] [file]...
    Each line backwards.
  -0  for lines that end in a zero byte
`,
	"shasum": `shasum [option]... [file]...
    Checksums of files.
  -a algorithm  1, 224, 256, 384 or 512; 1 without it
  -c            checks the sums that a file lists
`,
	"tar": `tar option... [file]...
    Packs files and folders into one archive, and unpacks it.
  -c                    makes an archive
  -x                    unpacks it
  -t                    lists what is in it
  -f archive            the archive's file
  -z                    packs or unpacks with gzip
  -v                    names each file
  -C folder             goes into a folder first
  --exclude=pattern     leaves files out
  --strip-components=n  leaves the first folders out of each name
`,
	"tree": `tree [option]... [folder]...
    Folders with all below them, drawn as a tree.
  -a          hidden files too
  -d          folders alone
  -f          each with its whole path
  -L depth    no deeper than this
  -P pattern  only files like this
  -I pattern  no files like this
  -s          with each file's size
`,
	"which": `which [option] name...
    Where a command is.
  -a  each place that has it
`,
	"zcat": `zcat [option]... [file]...
    What packed files hold, to standard output. The files stay as they are.
  -l  lists them, with the size of what they hold
`,
}

// Says what a command of the shell does: one of bash's own in the interpreter's words, and any other by its --help.
func (self *Call) Help(ctx context.Context, name string) int {
	if text := commandTexts[name]; text != "" {
		return self.print("%s", text)
	}
	if !isShellBuiltin(name) && self.shell.commands[name] != nil {
		// what some answer to it is 1 and more, as with the real ones
		self.Run(ctx, name, "--help")
		return 0
	}
	if self.script == nil {
		return self.Fail("only the shell itself has help for its own")
	}
	status := interp.ExitStatus(0)
	if err := self.script.native(ctx, "help", name); err != nil && !errors.As(err, &status) {
		return 1
	}
	return int(status)
}
