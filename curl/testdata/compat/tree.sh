# The files that every case of curl starts from, on both sides.
mkdir -p /tmp/w/dir
cd /tmp/w
printf 'alpha\nbeta\n' > a.txt
printf 'one two\r\nthree\n' > b.txt
printf '' > empty.txt
printf '{"name":"lamp","n":3}\n' > data.json
printf '01234' > half.txt
printf 'old\n' > old.txt
printf 'X-File: from a file\n# a remark\n\nX-Second: 2\n' > headers.txt
printf '# options\nurl = "http://site.example/echo"\nuser-agent = "from config"\n-H "X-Config: yes"\nsilent\n' > options.conf
printf 'http://site.example/pages/one\nhttp://site.example/pages/two\n' > urls.txt
printf '# Netscape HTTP Cookie File\nsite.example\tFALSE\t/\tFALSE\t0\tkept\tfrom-file\n.site.example\tTRUE\t/\tFALSE\t4102444800\twide\tyes\nother.example\tFALSE\t/\tFALSE\t0\telse\tno\nsite.example\tFALSE\t/\tTRUE\t0\tsafe\tonly-https\n' > jar.txt
printf 'a\000b\001\377\n\200tail' > bin.dat
printf 'pic' > pic.png
