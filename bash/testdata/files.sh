printf 'alpha beta\ngamma\ndelta epsilon zeta\n' > a.txt
printf 'one\ntwo\n' > b.txt
printf '1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n' > nums.txt
printf 'a\tb\tc\n\tlead\ttrail\t\nlong word\tx\n' > tabs.txt
printf 'x\n\n\n\ny\n\nz\n' > blank.txt
printf 'first\nlast' > noend.txt
printf 'pear\napple\nApple\nfig\npear\nbanana\nfig\nfig\nBanana\n' > words.txt
printf '10\n9\n-3\n2.5\nabc\n007\n1e3\n\n 4\n-3\n' > mixed.txt
printf 'bob 30\nann 4\ncat 30\nann 25\ndan 100\n' > table.txt
printf 'ann:x:30\nbob:y:4\ncat:x:100\ndan:z:25\n' > colon.txt
printf 'ann:red\ncat:blue\neve:green\n' > colon2.txt
printf '1K\n2M\n500\n1G\n3K\n10K\n0\n' > sizes.txt
printf 'v1.10\nv1.2\nv1.2.1\nv1.9\nv2.0~rc1\nv2.0\n' > versions.txt
printf 'Mar\njan\nDEC\nxyz\nFeb\n' > months.txt
printf 'a  b    c\n   lead\n        eight  spaces\n' > spaces.txt
printf 'the quick brown fox jumps over the lazy dog and runs\n' > long.txt
mkdir dir; printf 'inner\n' > dir/in.txt; printf 'hid\n' > dir/.hid
ln -s a.txt link
mkdir -p tree/src/pkg tree/docs; printf 'package main\n\nfunc main() {\n\tprintln("hello")\n}\n' > tree/src/main.go; printf 'package pkg\n\n// TODO: hello again\nfunc Add(a, b int) int { return a + b }\n' > tree/src/pkg/add.go
printf '# Title\n\nHello world, see [link](http://x.y).\nTODO one\ntodo two\n' > tree/docs/readme.md; printf '' > tree/empty; printf 'key=1\nname = "plum"\n[section]\nkey=2\n# note\n' > tree/conf.ini
