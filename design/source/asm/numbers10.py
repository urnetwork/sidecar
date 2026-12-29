"""The numbers of the owner's register from 1457 on, by the day of each decision, for every script that counts them. A
number that isn't here has no row: it was given to a question that was never answered, or that another number answers.
"""
DAYS = {
    '2026-12-26': [
        1458, 1459, 1461, 1463, 1464, 1466, 1467, 1469, 1470, 1471, 1472, 1473, 1475, 1476, 1477, 1478, 1479,
        1480, 1487, 1489, 1490, 1491, 1492, 1493, 1496, 1497, 1498, 1499, 1500, 1501, 1502, 1504, 1505, 1507,
        1509,
    ],
    '2026-12-27': [
        1514, 1515, 1525, 1526, 1527, 1528, 1530, 1533, 1535, 1539, 1540, 1543, 1544, 1545, 1548, 1554, 1557,
        1558, 1559, 1560, 1562, 1565, 1569, 1575, 1583, 1584, 1585, 1586, 1588, 1590, 1592, 1593, 1594, 1595,
        1596, 1597, 1598, 1599, 1601, 1602, 1603, 1610, 1611, 1612, 1613, 1614, 1616, 1617, 1619, 1620, 1621,
        1624, 1625, 1627, 1628, 1630, 1632, 1633, 1634, 1635,
    ],
    '2026-12-28': [
        1637, 1641, 1644, 1647, 1648, 1649, 1650, 1652, 1654, 1655, 1656, 1657, 1658, 1659, 1660, 1661, 1666,
        1674, 1676, 1677, 1683, 1684,
    ],
    '2026-12-29': [
        1685, 1687, 1688, 1689, 1690, 1692,
    ],
}
DATES = {_n: _day for _day, _ns in DAYS.items() for _n in _ns}
MAXD = max(DATES)
# The build's folds start at 901. The owner's release-key amendment occupies 822.
RESERVED = set(range(823, 901)) | set(range(1103, 1120)) | (set(range(1457, MAXD)) - set(DATES))
