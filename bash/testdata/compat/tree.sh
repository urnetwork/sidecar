# The files that every case starts from, on both sides. Under /evs is only what a network's repositories can hold: no link,
# no empty folder and no mode. Links and empty folders are in /tmp.
mkdir -p /evs/plum/dir/deep /evs/plum/logs /evs/plum/src/pkg /evs/plum/docs /evs/lamps/parts /tmp/work/hollow
cd /evs/plum
printf 'alpha beta\ngamma\ndelta epsilon zeta\n' > a.txt
printf 'one\ntwo\n' > b.txt
printf '' > empty.txt
printf '\n' > newline.txt
printf 'first\nlast' > noend.txt
printf 'x\n\n\n\ny\n\nz\n' > blank.txt
printf '1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n' > nums.txt
printf '10\n9\n-3\n2.5\nabc\n007\n1e3\n\n 4\n-3\n' > mixed.txt
printf 'pear\napple\nApple\nfig\npear\nbanana\nfig\nfig\nBanana\n' > words.txt
printf 'apple\nbanana\nfig\npear\n' > sorted.txt
printf 'apple\ncherry\nfig\n' > sorted2.txt
printf 'bob 30\nann 4\ncat 30\nann 25\ndan 100\n' > table.txt
printf 'ann:x:30\nbob:y:4\ncat:x:100\ndan:z:25\n' > colon.txt
printf 'ann:red\ncat:blue\neve:green\n' > colon2.txt
printf 'a\tb\tc\n\tlead\ttrail\t\nlong word\tx\n' > tabs.txt
printf 'a  b    c\n   lead\n        eight  spaces\n' > spaces.txt
printf 'the quick brown fox jumps over the lazy dog and runs\n' > long.txt
printf 'win\r\ndos\r\n' > crlf.txt
printf '1K\n2M\n500\n1G\n3K\n10K\n0\n' > sizes.txt
printf 'v1.10\nv1.2\nv1.2.1\nv1.9\nv2.0~rc1\nv2.0\n' > versions.txt
printf 'Mar\njan\nDEC\nxyz\nFeb\n' > months.txt
printf 'a\000b\001\377\n\200tail' > bin.dat
printf 'caf\303\251 na\303\257ve \342\202\254\n' > utf8.txt
printf 'id,name,qty\n1,"lamp, oil",3\n2,wick,12\n3,"glass ""tall""",0\n' > stock.csv
printf '{"shop":"plum","items":[{"name":"lamp","qty":3,"tags":["oil","brass"]},{"name":"wick","qty":12,"tags":[]}],"open":true,"note":null}\n' > shop.json
printf '{"n":1}\n{"n":2}\n' > lines.json
printf '{"broken": \n' > bad.json
printf 'inner\n' > dir/in.txt
printf 'hid\n' > dir/.hid
printf 'deep\n' > dir/deep/d.txt
printf 'spaced\n' > 'with space.txt'
printf 'dashed\n' > ./-dash.txt
printf 'dot\n' > .hidden
printf 'star\n' > 'a*b.txt'
printf '2026-12-01 10:00 INFO start\n2026-12-01 10:05 ERROR disk full\n2026-12-01 10:06 INFO stop\n' > logs/one.log
printf '2026-12-02 09:00 INFO start\n2026-12-02 09:01 WARN slow\n2026-12-02 09:02 ERROR no wick\n2026-12-02 09:03 ERROR no oil\n' > logs/two.log
printf 'package main\n\nfunc main() {\n\tprintln("hello")\n}\n' > src/main.go
printf 'package pkg\n\n// TODO: hello again\nfunc Add(a, b int) int { return a + b }\n' > src/pkg/add.go
printf '# Title\n\nHello world, see [link](http://x.example).\nTODO one\ntodo two\n' > docs/readme.md
printf 'key=1\nname = "plum"\n[section]\nkey=2\n# note\n' > docs/conf.ini
i=1; while [ $i -le 300 ]; do echo "row $i $((i * 7 % 101))"; i=$((i + 1)); done > rows.txt
cd /evs/lamps
printf 'one\nTWO\nthree\n' > b.txt
printf 'brass\nglass\n' > parts/list.txt
printf 'alpha beta\ngamma\ndelta epsilon zeta\n' > a.txt
cd /tmp/work
printf 'temporary\n' > t.txt
ln -s t.txt link
ln -s nowhere broken
ln -s /evs/plum/dir tree
cd /
touch -d '2026-12-01 10:00:00 UTC' /evs/plum/* /evs/plum/.hidden /evs/plum/*/* /evs/plum/dir/.hid /evs/plum/*/*/* /evs/lamps/* /evs/lamps/*/* /tmp/work/t.txt /tmp/work/hollow
touch -d '2026-11-15 08:30:00 UTC' /evs/plum/b.txt
touch -d '2026-12-05 23:59:59 UTC' /evs/plum/a.txt
touch -d '2026-12-01 10:00:00 UTC' /evs/plum /evs/lamps /tmp/work
