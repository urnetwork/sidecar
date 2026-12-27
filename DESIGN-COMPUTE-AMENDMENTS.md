# Compute design amendments

**Folded into DESIGN-COMPUTE.md on 2026-12-15.** The owner lifted the 2026-12-06 freeze for this one fold (QD-1834):
every answer this file held is folded into [DESIGN-COMPUTE.md](DESIGN-COMPUTE.md) where it governs, as QD-1483 asked,
and DESIGN-COMPUTE.md's "How to read" says how ("Folded answers"). An answer to an appendix question is marked
confirmed where the question is asked and in Appendix B, and Appendix G.2 lists only what is still open; every other
answer stands whole in its main section as a paragraph that begins "Amended by the owner", and each other section it
amends ends with a line naming it. This file keeps only what the fold could not place, what it did not write, and an
index of where each answer now stands. Its text before the fold, every item as recorded, is in git history: sidecar
50d617c3f.

Four of the plan's readings had left this file before the fold: QD-1248 to QD-1251, which the owner folded into
DESIGN-COMPUTE.md §3.3 and §26 on 2026-11-24, in the change that lined §26 up with
[owner decision 778](DESIGN.md#od-778) (sidecar e9478d45), and which track dr18-compute-fences then took out (6291c6284;
their items as recorded are in its parent). The fold did not index them. Since 2026-12-17 (the amendments audit's AU-14)
each stands in DESIGN-COMPUTE.md as the others do, in a paragraph that begins "Amended by the owner" and names where
the owner's own words carry it, which govern, and the index below lists them.

Since 2026-12-06 every other design change, fixes included, is an entry in [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md)
([HANDOFF.md](HANDOFF.md) section 11), and nothing new is added here. The second pass's entries quote DESIGN-COMPUTE.md
as the fold left it. The third pass has its own file, [DESIGN-THIRD-PASS.md](DESIGN-THIRD-PASS.md). Its entries 1 and 2 were folded into
DESIGN-COMPUTE.md §52 and §53 on 2026-12-23. The opening check of its entry 3, on skills, is §54 since
2026-12-24, and the rest of that entry waits there.

**Checked again 2026-12-23.** No decided answer waits here. QD-1260 stays as the record of a refused answer, and the
notes under "What the fold did not write" still hold. The questions of the third pass's entries 1 and 2 are
taken as recommended under the owner's words of 2026-12-23 (CO-188), and Appendix G.2 of DESIGN-COMPUTE.md holds the
one that is left. Entry 3's questions stand in its own text.

## Not folded

### QD-1260 (Q-BAL-16): When a direct call's provider charges more than the call's budget reservation, as when it serves a costlier model than the device declared, who pays the rest?
*§9.16. In Appendix G.2's open list, blocking M12b's entry, and in G.1 as the one G.1 decision the design left open, which the second review added (R2-10) after CO-42 and CO-44. The design's answer, (b).*

URnetwork pays the rest, with §9.7's reservation, at most $5 across a network's open direct calls; the network is charged the reservation and flagged. Why: charging the network past its budgets breaks the caps §16.4 promises (an agent at $4.90 of its $5 could reserve $0.05 and be charged $2); refusing a direct call without a bound the provider enforces unless every applicable budget has room for the provider's costliest worst case would strand up to that worst case, about $3, of every $5 agent budget, as Q-BAL-14 found for balances. This answer keeps every cap, still charges a lying device in full wherever its budgets have room, and costs URnetwork at most $5 a network at once, and $10 in the 30 days before a second mismatch ends its direct calls (§9.11), nothing where a provider enforces a signed bound (§6.6).

Builds: BAL-M12-21, INFER-M12-04, INFER-M12-05. Question: `compute-plan-q-bal-16-direct-call-s-provider-charges.md`.

**Not folded (2026-12-15).** The owner later decided Q-BAL-16 against this answer: "Charge past the budget" (QD-1678,
2026-12-02, the simplification review's Q-BAL-16), and again on 2026-12-09 (CO-103, which
[DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md) entry 16 folds with CO-104). Marking Q-BAL-16 confirmed would record an
answer the owner has since refused. Entry 28 item 12 and CO-103 settle Q-BAL-16 in full against the network.
This answer stays here as the record of what stood before.

## What the fold did not write

- **QD-1479's rows.** The fold writes the owner's words after the owner statements' table and the answer in §4.10,
  §10.1 and §10.10, with a line naming it in §4.2, §4.4, §4.7, §4.9, §9.1 and §19.2. It does not rewrite each row the
  compute plan's CR-1 to CR-30 name (`.stack/plan/COMPUTE-AMENDMENTS.md`): the answer governs those rows where they
  differ. The simplification of 2026-12-02 (QD-1636 to QD-1638) replaced the automated payout of CR-3 and CR-13 to
  CR-30, later answers changed Chutes' terms in CR-8, CR-10, CR-11 and CR-29, and DESIGN-SECOND-PASS.md's entry 28
  rewrites those rows with them. CR-1's CO-56 went to the owner's own CO-56, so the owner's words carry no CO number
  until the owner's numbering gives one ([owner decision 906](DESIGN.md#od-906) holds them in DESIGN.md).
- **§14.6's rows.** The answers that change compute's metadata rows stand at the end of §14.6, whole or in a line
  naming those placed in their main sections (QD-1237, QD-1243, QD-1252, QD-1367, QD-1374, QD-1388, QD-1409, QD-1434, QD-1438, QD-1452, QD-1460, QD-1461, QD-1475, QD-1476 and QD-1491); DESIGN.md's §2.8 already carries their words, and
  the rows' own cells are not rewritten.
- **QD-1379's ticket path.** The reading noted that §5.4 serves the policy at `https://ur.io/compute/policy/v1/<version>.json`
  and the tickets at `ur.io/compute/policy/<version>/tickets/<day>.bin`, without the `v1` segment; the fold left both
  as written. Since 2026-12-17 (the amendments audit's AU-14) §5.4's QD-1379 paragraph gives the path the build serves
  and fetches, `https://ur.io/compute/policy/v1/tickets/<day>.bin`, beside the policy files (`AttestSettings.FetchBaseUrls`,
  attest_policy_fetch.go), and says how it reads the reading's `<version>`.
- **The later capture.** Track compute-amendment-capture (sidecar e5416c22, never landed) filed later owner decisions
  in this file: QD-1485 (2026-11-30), which no design document carried, and which the fold places in §28.16 and
  Appendix J; and QD-1636 to QD-1638, QD-1658, QD-1671, QD-1696 and QD-1697 (2026-12-02 and after), which
  DESIGN-SECOND-PASS.md's entries 28 and 30 carry for the second pass. The fold takes QD-1485 alone, and the branch is
  not merged.
- **The sdk's surface table.** sdk's `sdkComputeMethodDiffers` recorded QD-1442's difference until §15.3's line was
  written; the fold writes the line, and the sdk's table follows it in the same track.

## Where each answer stands

| Answer | Question | In DESIGN-COMPUTE.md |
|---|---|---|
| QD-1233 | the plan's reading | §19.3 |
| QD-1234 | the plan's reading | §24.7 |
| QD-1235 | the plan's reading | §23.11 |
| QD-1236 | the plan's reading | §23.6 |
| QD-1237 | the plan's reading | §6.3 |
| QD-1238 | the plan's reading | §9.9 |
| QD-1239 | the plan's reading | §14.2 |
| QD-1240 | the plan's reading | §24.10 |
| QD-1241 | the plan's reading | §6.6 |
| QD-1242 | the plan's reading | §2.8 |
| QD-1243 | the plan's reading | §5.8 |
| QD-1244 | the plan's reading | §10.2 |
| QD-1245 | the plan's reading | §10.5 |
| QD-1246 | the plan's reading | §14.3 |
| QD-1247 | the plan's reading | §4.6 |
| QD-1248 | the plan's reading | §26.7, folded by the owner (e9478d45) |
| QD-1249 | the plan's reading | §26.5, folded by the owner (e9478d45) |
| QD-1250 | the plan's reading | §3.3, folded by the owner (e9478d45) |
| QD-1251 | the plan's reading | §26.5, folded by the owner (e9478d45) |
| QD-1252 | the plan's reading | §9.4 |
| QD-1253 | the plan's reading | §15.4 |
| QD-1254 | the plan's reading | Appendix D |
| QD-1255 | the plan's reading | Appendix D |
| QD-1256 | the plan's reading | §5.4 |
| QD-1257 | the plan's reading | §4.6 |
| QD-1258 | Q-BAL-10 | confirmed where §9.16 asks it, and in Appendix B |
| QD-1259 | Q-BAL-11 | confirmed where §9.16 asks it, and in Appendix B |
| QD-1260 | Q-BAL-16 | not folded: above |
| QD-1261 | Q-BAL-7 | confirmed where §9.16 asks it, and in Appendix B |
| QD-1262 | Q-BAL-8 | confirmed where §9.16 asks it, and in Appendix B |
| QD-1263 | Q-CACL-1 | confirmed where §16.8 asks it, and in Appendix B |
| QD-1264 | Q-CACL-3 | confirmed where §16.8 asks it, and in Appendix B |
| QD-1265 | Q-CONN-1 | confirmed where §25.16 asks it, and in Appendix B |
| QD-1266 | Q-CONN-10 | confirmed where §25.16 asks it, and in Appendix B |
| QD-1267 | Q-CONN-12 | confirmed where §25.16 asks it, and in Appendix B |
| QD-1268 | Q-CONN-14 | confirmed where §25.16 asks it, and in Appendix B |
| QD-1269 | Q-CONN-15 | confirmed where §25.16 asks it, and in Appendix B |
| QD-1270 | Q-CONN-16 | confirmed where §25.16 asks it, and in Appendix B |
| QD-1271 | Q-CONN-17 | confirmed where §25.16 asks it, and in Appendix B |
| QD-1272 | Q-CONN-4 | confirmed where §25.16 asks it, and in Appendix B |
| QD-1273 | Q-CONN-9 | confirmed where §25.16 asks it, and in Appendix B |
| QD-1274 | Q-CPHASE-2 | superseded by CO-82 and CO-84, see §19.10 and Appendix B |
| QD-1275 | Q-CPHASE-3 | confirmed where §19.10 asks it, and in Appendix B |
| QD-1276 | Q-CTRUST-1 | confirmed where §2.10 asks it, and in Appendix B |
| QD-1277 | Q-CTRUST-2 | confirmed where §2.10 asks it, and in Appendix B |
| QD-1278 | Q-CTXH-1 | confirmed where §24.14 asks it, and in Appendix B |
| QD-1279 | Q-CTXH-10 | confirmed by CO-75 in §24.14 and Appendix B |
| QD-1280 | Q-CTXH-11 | confirmed where §24.14 asks it, and in Appendix B |
| QD-1281 | Q-CTXH-14 | confirmed where §24.14 asks it, and in Appendix B |
| QD-1282 | Q-CTXH-15 | confirmed where §24.14 asks it, and in Appendix B |
| QD-1283 | Q-CTXH-16 | confirmed where §24.14 asks it, and in Appendix B |
| QD-1284 | Q-CTXH-2 | confirmed where §24.14 asks it, and in Appendix B |
| QD-1285 | Q-CTXH-3 | confirmed where §24.14 asks it, and in Appendix B |
| QD-1286 | Q-CTXH-4 | confirmed where §24.14 asks it, and in Appendix B |
| QD-1287 | Q-CTXH-6 | confirmed where §24.14 asks it, and in Appendix B |
| QD-1288 | Q-CTXH-9 | confirmed where §24.14 asks it, and in Appendix B |
| QD-1289 | Q-ENC-1 | confirmed where §11.16 asks it, and in Appendix B |
| QD-1290 | Q-ENC-12 | confirmed where §11.16 asks it, and in Appendix B |
| QD-1291 | Q-ENC-13 | confirmed where §11.16 asks it, and in Appendix B |
| QD-1292 | Q-ENC-14 | confirmed where §11.16 asks it, and in Appendix B |
| QD-1293 | Q-ENC-2 | confirmed where §11.16 asks it, and in Appendix B |
| QD-1294 | Q-ENC-3 | confirmed where §11.16 asks it, and in Appendix B |
| QD-1295 | Q-ENC-5 | confirmed where §11.16 asks it, and in Appendix B |
| QD-1296 | Q-ENC-6 | confirmed where §11.16 asks it, and in Appendix B |
| QD-1297 | Q-ENC-7 | confirmed where §11.16 asks it, and in Appendix B |
| QD-1298 | Q-ENC-8 | confirmed where §11.16 asks it, and in Appendix B |
| QD-1299 | Q-FETCH-2 | confirmed where §22.11 asks it, and in Appendix B |
| QD-1300 | Q-FETCH-3 | confirmed where §22.11 asks it, and in Appendix B |
| QD-1301 | Q-FETCH-4 | confirmed where §22.11 asks it, and in Appendix B |
| QD-1302 | Q-FETCH-5 | confirmed where §22.11 asks it, and in Appendix B |
| QD-1303 | Q-FETCH-7 | confirmed where §22.11 asks it, and in Appendix B |
| QD-1304 | Q-GIT-1 | confirmed where §13.11 asks it, and in Appendix B |
| QD-1305 | Q-GIT-2 | confirmed where §13.11 asks it, and in Appendix B; amended there by owner decision 1146 (2026-12-23) |
| QD-1306 | Q-GW-1 | confirmed where §8.12 asks it, and in Appendix B |
| QD-1307 | Q-GW-2 | confirmed where §8.12 asks it, and in Appendix B |
| QD-1308 | Q-GW-3 | confirmed where §8.12 asks it, and in Appendix B |
| QD-1309 | Q-GW-4 | confirmed where §8.12 asks it, and in Appendix B |
| QD-1310 | Q-GW-5 | confirmed where §8.12 asks it, and in Appendix B |
| QD-1311 | Q-GW-6 | confirmed where §8.12 asks it, and in Appendix B |
| QD-1312 | Q-GW-7 | confirmed where §8.12 asks it, and in Appendix B |
| QD-1313 | Q-HARN-1 | confirmed where §7.15 asks it, and in Appendix B |
| QD-1314 | Q-HARN-10 | confirmed where §7.15 asks it, and in Appendix B |
| QD-1315 | Q-HARN-11 | confirmed where §7.15 asks it, and in Appendix B |
| QD-1316 | Q-HARN-2 | confirmed where §7.15 asks it, and in Appendix B |
| QD-1317 | Q-HARN-3 | confirmed where §7.15 asks it, and in Appendix B |
| QD-1318 | Q-HARN-4 | confirmed where §7.15 asks it, and in Appendix B |
| QD-1319 | Q-HARN-5 | confirmed where §7.15 asks it, and in Appendix B |
| QD-1320 | Q-HARN-6 | confirmed where §7.15 asks it, and in Appendix B |
| QD-1321 | Q-HARN-7 | confirmed where §7.15 asks it, and in Appendix B |
| QD-1322 | Q-HARN-8 | confirmed where §7.15 asks it, and in Appendix B |
| QD-1323 | Q-HARN-9 | confirmed where §7.15 asks it, and in Appendix B |
| QD-1324 | Q-INFER-1 | confirmed where §6.11 asks it, and in Appendix B |
| QD-1325 | Q-INFER-6 | confirmed where §6.11 asks it, and in Appendix B |
| QD-1326 | Q-INFER-7 | confirmed where §6.11 asks it, and in Appendix B |
| QD-1327 | Q-LSTN-1 | confirmed where §26.14 asks it, and in Appendix B |
| QD-1328 | Q-LSTN-10 | confirmed where §26.14 asks it, and in Appendix B |
| QD-1329 | Q-LSTN-2 | confirmed where §26.14 asks it, and in Appendix B |
| QD-1330 | Q-LSTN-4 | confirmed where §26.14 asks it, and in Appendix B |
| QD-1331 | Q-LSTN-5 | confirmed where §26.14 asks it, and in Appendix B |
| QD-1332 | Q-LSTN-7 | confirmed where §26.14 asks it, and in Appendix B |
| QD-1333 | Q-LSTN-8 | confirmed where §26.14 asks it, and in Appendix B |
| QD-1334 | Q-LSTN-9 | confirmed where §26.14 asks it, and in Appendix B |
| QD-1335 | Q-MAILCAL-1 | confirmed where §23.15 asks it, and in Appendix B |
| QD-1336 | Q-MAILCAL-11 | confirmed where §23.15 asks it, and in Appendix B |
| QD-1337 | Q-MAILCAL-12 | confirmed where §23.15 asks it, and in Appendix B |
| QD-1338 | Q-MAILCAL-14 | confirmed where §23.15 asks it, and in Appendix B |
| QD-1339 | Q-MAILCAL-15 | confirmed where §23.15 asks it, and in Appendix B |
| QD-1340 | Q-MAILCAL-2 | confirmed where §23.15 asks it, and in Appendix B |
| QD-1341 | Q-MAILCAL-3 | confirmed where §23.15 asks it, and in Appendix B |
| QD-1342 | Q-MAILCAL-4 | confirmed where §23.15 asks it, and in Appendix B |
| QD-1343 | Q-MAILCAL-7 | confirmed where §23.15 asks it, and in Appendix B |
| QD-1344 | Q-PROV-9 | confirmed where §4.10 asks it, and in Appendix B |
| QD-1345 | Q-SAFE-1 | confirmed where §27.15 asks it, and in Appendix B |
| QD-1346 | Q-SAFE-3 | confirmed where §27.15 asks it, and in Appendix B |
| QD-1347 | Q-SAFE-4 | confirmed where §27.15 asks it, and in Appendix B |
| QD-1348 | Q-SAFE-5 | confirmed where §27.15 asks it, and in Appendix B |
| QD-1349 | Q-SAFE-8 | confirmed where §27.15 asks it, and in Appendix B |
| QD-1350 | Q-SAFE-9 | confirmed where §27.15 asks it, and in Appendix B |
| QD-1351 | Q-SKILL-1 | confirmed where §20.13 asks it, and in Appendix B |
| QD-1352 | Q-SKILL-2 | confirmed where §20.13 asks it, and in Appendix B |
| QD-1353 | Q-SKILL-3 | confirmed where §20.13 asks it, and in Appendix B |
| QD-1354 | Q-SKILL-4 | confirmed where §20.13 asks it, and in Appendix B |
| QD-1355 | Q-SKILL-5 | confirmed where §20.13 asks it, and in Appendix B |
| QD-1356 | Q-SRCH-11 | confirmed where §21.14 asks it, and in Appendix B |
| QD-1357 | Q-SRCH-12 | confirmed where §21.14 asks it, and in Appendix B |
| QD-1358 | Q-SRCH-2 | confirmed where §21.14 asks it, and in Appendix B |
| QD-1359 | Q-SRCH-3 | confirmed where §21.14 asks it, and in Appendix B |
| QD-1360 | Q-SRCH-4 | confirmed where §21.14 asks it, and in Appendix B |
| QD-1361 | Q-SRCH-6 | confirmed where §21.14 asks it, and in Appendix B |
| QD-1362 | Q-SRCH-7 | confirmed where §21.14 asks it, and in Appendix B |
| QD-1363 | Q-SRCH-9 | confirmed where §21.14 asks it, and in Appendix B |
| QD-1364 | Q-SSH-1 | confirmed where §12.12 asks it, and in Appendix B |
| QD-1365 | Q-SSH-2 | confirmed where §12.12 asks it, and in Appendix B |
| QD-1366 | the plan's reading | Appendix D |
| QD-1367 | the plan's reading | §14.4 |
| QD-1368 | the plan's reading | §27.6 |
| QD-1369 | the plan's reading | §27.6 |
| QD-1370 | the plan's reading | §27.5; §27.5's desktop row names the helper |
| QD-1371 | the plan's reading | §27.6 |
| QD-1372 | the plan's reading | §27.8 |
| QD-1373 | the plan's reading | §27.6 |
| QD-1374 | the plan's reading | §21.5 |
| QD-1375 | the plan's reading | §14.4 |
| QD-1376 | the plan's reading | §9.7 |
| QD-1377 | the plan's reading | §21.5 |
| QD-1378 | the plan's reading | §20.4 |
| QD-1379 | the plan's reading | §5.4 |
| QD-1380 | the plan's reading | §15.1 |
| QD-1381 | the plan's reading | §15.1 |
| QD-1383 | the plan's reading | §21.5 |
| QD-1386 | the build's | §6.3 |
| QD-1388 | the build's | §14.6 |
| QD-1389 | the build's | §16.2 |
| QD-1390 | the build's | §16.3 |
| QD-1391 | the build's | §16.3 |
| QD-1392 | the build's | §16.6 |
| QD-1398 | the build's | §28.6 |
| QD-1401 | the build's | §6.5 |
| QD-1408 | the plan's reading | §6.5 |
| QD-1409 | the plan's reading | §14.3 |
| QD-1410 | the plan's reading | §7.5 |
| QD-1411 | the plan's reading | §6.5; a row of Appendix I |
| QD-1412 | the plan's reading | Appendix D; a row of Appendix I |
| QD-1413 | the plan's reading | §6.5 |
| QD-1414 | the plan's reading | §25.5 |
| QD-1415 | the plan's reading | §7.10 |
| QD-1416 | the plan's reading | §7.10 |
| QD-1417 | the plan's reading | §16.5 |
| QD-1418 | the plan's reading | §12.5 |
| QD-1430 | the build's | §6.5 |
| QD-1431 | the build's | §28.9 |
| QD-1433 | the build's | §16.5 |
| QD-1434 | the build's | §20.4 |
| QD-1435 | the build's | §20.4 |
| QD-1436 | the build's | §16.3 |
| QD-1438 | the build's | §14.6 |
| QD-1439 | the build's | §17.2 |
| QD-1440 | the build's | §25.12 |
| QD-1441 | the build's | §16.5 |
| QD-1442 | the build's | §15.3; §15.3's `StorePurchase(api, market, json)` line |
| QD-1443 | the build's | §2.9; D-CTRUST-1 and its Appendix A row read IC-1 to IC-25 |
| QD-1444 | the build's | §2.5 |
| QD-1445 | the build's | §24.8 |
| QD-1449 | the build's | §2.5 |
| QD-1451 | the build's | §28.7 |
| QD-1452 | the build's | §14.6 |
| QD-1453 | the build's | §21.5 |
| QD-1454 | the build's | §8.5 |
| QD-1456 | the build's | §13.4 |
| QD-1460 | the build's | §14.4 |
| QD-1461 | the build's | §14.4 |
| QD-1465 | the build's | §27.8 |
| QD-1466 | the build's | §25.8 |
| QD-1467 | the build's | §22.4 |
| QD-1468 | the build's | §23.6 |
| QD-1469 | the build's | §23.7 |
| QD-1470 | the build's | §21.6 |
| QD-1471 | the build's | §4.6 |
| QD-1472 | the build's | §16.6 |
| QD-1473 | the build's | §16.6 |
| QD-1475 | the build's | §6.6 |
| QD-1476 | the build's | §9.11 |
| QD-1478 | the build's | §22.4 |
| QD-1479 | the owner's own | the owner statements (after the table), §4.10, §10.1 and §10.10; named in §4.2, §4.4, §4.7, §4.9, §9.1 and §19.2 |
| QD-1491 | the planner's, on QD-1479 | §14.4 |
| QD-1485 | the owner's own, filed by no earlier fold | §28.16; five rows of Appendix J |
