package calc

// The first line says what it is, in the owner's words. What stands under "Beyond Excel" is only what works in this build.
const helpText = `Excel formulas for your files: a subset of Excel, and more: columns by name, groups, and any CSV or piped table.

  ur calc '(40.00 + 112.50) * 1.2'                    183.00
  ur calc '=ROUND(AVERAGE(12, 15, 19), 2)'            15.33
  ur calc 'sum(price)' orders.csv                     a column by its header
  ur calc 'sum(price), count(price)' orders.csv --by customer
  grep 2026 orders.csv | ur calc 'max(C:C)'           a table from a pipe, by letter
  ur calc 'edate(2025-01-31, 1)'                      2025-02-28

As in Excel: a formula that it takes gives Excel's answer, exact in decimals.
  cells and ranges by letter: C2, C2:C11, C:C, B2:D11. Row 1 is the header
  names in either case, 15% is 0.15, <> is not equal
  a text or an empty cell in a range is passed over, and named on standard error
  SUMIF, COUNTIF, AVERAGEIF and their like: sumif(customer, "Ilse", price)

Beyond Excel:
  a column by its header: price, [unit price], "unit price", a cell or a range by it: price2, price2:price11
  files after the expression, or a table on standard input: CSV, TSV, semicolons, Markdown, JSON
  lines, numbers one a line.
  Several files count as one table, and each is named with its rows
  --by <columns>       a row for each group, with a header. --by file for a row per file
                       --by 'month(day)' reckons them
  days are written 2025-03-14, in answers too: 2025-03-14 + 30, due - today(), 2025-03-14 + 24 months
                       14 March 2025 and Mar 14, 2025 are read as well
  where <condition>    only those rows: sum(price) where customer = "Ilse" and day >= 2025-03-01
                       =, <>, <, <=, >, >=, like "Il*", with and, or, not. --where <condition> is the same
  --as <name>          what the result's column is called. price * 1.2 is a value for each row, and with a name
                       it is a column more of the table
  --header, --no-header, --separator <, ; tab none>, --decimal <. or ,>    where its content doesn't tell
  --json               the answer with the files, columns and cells it is from

`

func Help() string { return helpText + listing() + "\n" }
