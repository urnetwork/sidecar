"""The numbers of the owner's register from 1457 on, by the day of each decision, for every script that counts them. A
number that isn't here has no row: it was given to a question that was never answered, or that another number answers.
"""
DAYS = {
    '2026-12-26': [
        1458, 1461, 1464, 1466, 1469, 1470, 1471, 1472, 1473, 1475, 1479, 1480, 1487, 1489, 1492, 1493, 1496,
        1497, 1498, 1500, 1501, 1502, 1504, 1509,
    ],
    '2026-12-27': [
        1515, 1526, 1530, 1539, 1543, 1544, 1545, 1557, 1558, 1562, 1565, 1583, 1584, 1585, 1586, 1588, 1590,
        1592, 1593, 1594, 1595, 1596, 1597, 1598, 1599, 1601, 1603, 1610, 1611, 1612, 1613, 1614, 1616, 1617,
        1619, 1621, 1624, 1625,
    ],
    '2026-12-28': [
        1660,
    ],
    '2026-12-29': [
        1700, 1701, 1702, 1703, 1704,
    ],
}
DATES = {_n: _day for _day, _ns in DAYS.items() for _n in _ns}
MAXD = max(DATES)
# The build's folds start at 901. The owner's release-key amendment occupies 822.
RESERVED = set(range(823, 901)) | set(range(1103, 1120)) | (set(range(1457, MAXD)) - set(DATES))
