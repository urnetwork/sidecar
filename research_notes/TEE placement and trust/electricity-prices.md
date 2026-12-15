# Electricity prices for AI data centres by region, and how much of the variation a data centre sees

*Filed 2026-12-11 for DESIGN-SECOND-PASS.md entry 21 (CO-113), whose questions Q-TEE-1 to Q-TEE-16 merge placement-and-policy.md's Q-PLACE-1 to Q-PLACE-7 and policy.md's Q-TT-1 to Q-TT-9. Local copies of the sources were kept with the research, outside the repository; paper notes are in factury's research/papers.*

Research notes for the question "with TEEs, can AI inference run wherever energy is cheapest, and what would that save?" This part covers power prices only. Data as of 2026-12-11: full-year 2025 and 2026 year to date where published. Every source was accessed 2026-12-11.

## Summary

1. **Spread.** In 2025-H1 2026 a large (10 MW and up) data-centre load paid from about $0.04/kWh to $0.29/kWh. Hydro-Québec's 50 MW rate was US 3.85¢ (Québec data centres average 4.8¢); Norway with its data-centre tax about 6¢; Texas industrial 6.4-6.8¢; the US industrial average 9.1¢ (2026 YTD); Germany 14-16.5¢; Ireland 18-20¢; Singapore's wholesale price alone 17¢ (Jan-Sep 2026); UK extra-large users 29¢ (Q2 2026).
2. **Anchors (Table 5).** Cheap $0.05/kWh, typical $0.09, expensive $0.20. A stress case of about $0.35 (range 0.32-0.40) applies to gas-linked markets if Q4 2026 spot levels pass through (Germany: €237/MWh in November, €303 over Dec 1-10).
3. **What the gap is worth.** Cheap against expensive is about $0.15/kWh, about $1,314 per kW of continuous load per year (derived). That is the same order as North American colocation rent ($195-235/kW-month, or $2,340-2,820/kW-year), which excludes power.
4. **Hourly spot variation is large.** The median 2025 daily max-minus-min was $0.13/kWh in Germany and South Australia, $0.05 at the ERCOT hub and $0.04 at SP15. Germany had 573 negative-price hours in 2025, and South Australia was negative in 30% of 5-minute intervals. ERCOT's cap is $5,000/MWh, but its hub spent only 2.2 hours above $1,000 in 2025.
5. **A flat 24/7 load sees little of it.** It pays the time-weighted average (about 12% below load-weighted at ERCOT), usually through hedged contracts or PPAs. Dropping the dearest 1% of hours saves 1-6% of energy cost in most markets (20-24% in New South Wales and South Australia). GPU work is worth far more than its power, so curtailing pays only for deferrable work (Duke: 76-126 GW of US headroom at 0.25-1% curtailment; Emerald AI: a 25% cut held for 3 hours).
6. **Access binds, not price.** Norway has stopped new data-centre reservations until August 2027, and Sweden has paused new connections of 50 MW or more until June 2027. Québec requires ministerial approval for 5 MW or more and proposes a data-centre rate of about 13 Canadian ¢ (twice today's). ERCOT tracks about 474 GW of large-load requests. Grid connection takes more than 4 years on average, and North American colocation vacancy is 1-1.4%.
7. **Taxes, network and capacity charges drive price.** Germany taxes data centres 2.05 ct/kWh while manufacturing pays 0.05. The Nordic countries removed data centres' tax breaks (Sweden and Norway 2023, Finland July 2026). PJM capacity at its caps adds about $13.5-13.9/MWh (derived), and Ohio and Pennsylvania industrial prices rose 18-25% in 2026 YTD.
8. **Gas-linked markets carry war risk.** The 2026 Middle East conflict removed about 20% of global LNG supply (IEA). Singapore's wholesale price reached S$412/MWh in September 2026, and Germany, NO2 and JEPX spiked in Q4 2026. ERCOT and Australia did not.
9. **Nordic "cheap" means the northern zones.** SE1 and SE2 averaged about €17/MWh in 2025, while southern NO2 tracks the continent (€232/MWh in December 2026).
10. **Legal limits on where US GPUs can go.** Iran is under a comprehensive embargo. Russia and Belarus are under a licence regime. China, Macau and the D:5 countries need an advanced-computing licence, as do further D:1 and D:4 destinations; in my unverified reading those include the Gulf states and Kazakhstan. China's cheap western power (about RMB 0.4/kWh) is tied to domestic chips.
11. **Biggest unknowns** (section 7): what hyperscalers actually pay under contract; primary large-user prices for Korea, India, UAE, Brazil, Chile, Paraguay, Ethiopia and Kazakhstan; China's east-west price gap; the outcome of Québec's data-centre rate case; and why prices spiked in Q4 2026 and how long it will last.

## Conventions

- **Exchange rates.** Rates are annual or monthly averages from the US Federal Reserve. Every USD figure converted from another currency is marked "derived".
  - 2024 data uses the G.5A 2024 averages. 2025 data uses the G.5A 2025 averages: EUR 1.1306, GBP 1.3192, AUD 0.6450 (USD per unit); CAD 1.3973, JPY 149.5686, KRW 1421.3963, CNY 7.1875, INR 87.1468, MYR 4.2809, SGD 1.3065, BRL 5.5891, NOK 10.3852, SEK 9.8060 (units per USD). Source: https://www.federalreserve.gov/releases/g5a/current/default.htm (released 2026-01-05).
  - 2026 data uses the Fed G.5 November 2026 monthly average: EUR 1.1055, GBP 1.3236 (USD per unit); CAD 1.4202, JPY 158.9532, CNY 6.6669, INR 93.63, MYR 4.0888, SGD 1.2861, NOK 9.5961, SEK 10.0497 (units per USD). Source: https://www.federalreserve.gov/releases/g5/current/default.htm (released 2026-12-08). This is a simplification for H1 2026 data.
  - SAR 3.751, AED 3.673 and ISK 128.262 per USD: IRS 2025 yearly averages, https://www.irs.gov/individuals/international-taxpayers/yearly-average-currency-exchange-rates (page updated 2026-09-17).
- **Units and taxes.** 1 ¢/kWh = $10/MWh. Business prices exclude VAT, because businesses recover it, unless stated.
- **Which consumption band a data centre falls in.** Eurostat's top band, IG, is 150,000 MWh a year or more. That is a flat load of 17.1 MW or more (150,000 ÷ 8,760; derived). Band IF (70,000-149,999 MWh) is about 8-17 MW. A 1 MW IT hall at PUE 1.3 uses about 11,400 MWh a year, which is band ID. Hyperscale and AI campuses are band IG. UK DESNZ uses the same top band: "Extra Large >150,000" MWh a year.
- **"Not found"** means I could not find or retrieve a primary figure in this pass. The shared web-search budget ran out twice during the work, which is why some countries rest on secondary sources (flagged "weak").

## 1. Delivered (retail) prices for large loads by region

### Table 1a. United States (EIA, industrial and commercial sectors, ¢/kWh = US cents)

EIA counts many data centres in the **commercial** sector, and since 2023 utilities have been reclassifying them. Both sectors are shown for that reason [R-EIA-T28, R-EIA-TIE].

| State | Industrial 2024 | Industrial 2025 | Industrial 2026 YTD (Jan-Sep) | Commercial 2025 | Commercial 2026 YTD | Note |
|---|---|---|---|---|---|---|
| US total | 8.13 | 8.51 | 9.14 | 13.37 | 14.07 | |
| Texas (ERCOT) | 6.12 | 6.35 | 6.79 | 8.56 | 8.65 | |
| Virginia (PJM, Dominion) | 8.99 | 9.49 | 10.05 | 9.95 | 11.24 | largest data-centre market |
| Ohio (PJM) | 7.10 | 8.39 | 10.22 | 11.58 | 13.52 | +25% YTD, PJM capacity |
| Pennsylvania (PJM) | 7.87 | 9.34 | 10.76 | 12.42 | 13.88 | |
| Illinois (PJM/MISO) | 8.83 | 9.63 | 10.61 | 13.10 | n/r | |
| Georgia | 7.21 | 7.88 | 8.68 | 11.53 | 12.03 | |
| Arizona | 7.90 | 8.05 | 7.94 | 12.45 | 12.25 | |
| Washington (hydro) | 6.61 | 7.00 | 7.21 | 10.97 | 11.83 | |
| Oregon | 8.05 | 8.20 | 8.39 | 9.80 | 10.46 | |
| California | 21.53 | 20.96 | 21.48 | 26.16 | 27.39 | most expensive |
| Wyoming | 7.96 | 8.65 | 8.72 | 9.53 | 9.82 | |
| North Dakota | 7.25 | 7.59 | 8.20 | 7.36 | 7.73 | |
| Louisiana | 5.61 | 6.18 | 6.58 | 11.19 | n/r | cheapest industrial |
| Oklahoma | 5.84 | 6.14 | 7.06 | 9.09 | n/r | |
| Tennessee (TVA) | 6.21 | 6.59 | 6.83 | 12.87 | n/r | |

Sources: R-EIA-A (2024 and 2025, final) and R-EIA-M (2026 YTD, preliminary). "n/r" means not retrieved.

### Table 1b. Europe (Eurostat band IG, 150 GWh a year or more, excluding VAT and recoverable taxes, EUR/kWh) and UK

| Country | 2025 (average of two halves) | USD/kWh 2025 (derived) | 2026 H1 | USD/kWh 2026 H1 (derived) | Data-centre caveat |
|---|---|---|---|---|---|
| EU-27 | 0.1113 | 0.126 | 0.1128 | 0.125 | |
| Germany | 0.1323 | 0.150 | 0.1267 (provisional) | 0.140 | Data centres pay 2.05 ct/kWh electricity tax, which manufacturing does not [P15]. Eurostat's 2025 components (energy + network + non-VAT taxes) total 0.1457 = $0.165 [P22] |
| France | 0.0654 | 0.074 | 0.0722 | 0.080 | |
| Ireland | 0.1759 | 0.199 | 0.1654 | 0.183 | |
| Netherlands | 0.1007 | 0.114 | 0.1058 | 0.117 | |
| Spain | 0.0907 | 0.103 | 0.0777 | 0.086 | |
| Italy | 0.1187 | 0.134 | 0.1332 | 0.147 | |
| Denmark | 0.1143 | 0.129 | 0.1246 | 0.138 | |
| Poland | 0.1711 | 0.194 | 0.1844 | 0.204 | |
| Sweden | 0.0605 | 0.068 | 0.0881 | 0.097 | Band reflects industry's 0.5 öre tax. Data centres pay the full energy tax, about 4.0 c€/kWh (3.1 in some northern municipalities) in 2025 [P17, P18]. Adding it gives about €0.10 = $0.11 (derived) |
| Norway | 0.0401 | 0.045 | 0.0502 | 0.055 | Data centres pay the standard 7.13 øre/kWh (2026; about $0.0074, derived), not industry's 0.60 [P20]. Adding it gives about $0.062 in 2026 (derived) |
| Finland (band IF, because IG is confidential) | 0.0467 | 0.053 | 0.0793 | 0.088 | Data centres move to tax class I (2.24 c€/kWh) from 1 July 2026 [P18, P19] |
| UK (DESNZ "Extra Large" band, over 150,000 MWh a year) | 21.38 p/kWh including Climate Change Levy (20.93 excluding) | 0.282 | Q1 2026: 21.42p; Q2 2026: 22.25p (provisional) | Q2: 0.294 | Data centres are excluded from the 2027 levy exemptions for industry (BICS) [P16] |

Sources:
- R-ESTAT: semi-annual data, dataset updated 2026-10-19. "2025" is the simple mean of the two halves (derived).
- R-DESNZ: annual and quarterly tables, updated 2026-09-29.
- P15-P22: from the price-components research below.
- Smaller sites pay more [R-ESTAT, H1 2026]:
  - Band IF (70-150 GWh) is about 2-20% above IG in most countries (Norway +42%).
  - Band IE (20-70 GWh) is about 15-35% above IG (Norway +92%).

### Table 1c. Other regions

| Place | Measure | Period | Local price | USD/kWh (derived) | Source | Quality and notes |
|---|---|---|---|---|---|---|
| Québec (Hydro-Québec) | Rate L, 50 MW, 85% load factor, 120 kV, excluding taxes | rates on 2025-04-01 | 5.52 Canadian ¢/kWh | 0.0385 (report's own rate, C$1 = US$0.6970) | R-HQ25 | primary |
| Québec, data centres today | Average paid | 2026 | 6.82 Canadian ¢/kWh | 0.048 | R-BNN | Hydro-Québec's own calculation |
| Québec, proposed data-centre rate (over 5 MW) | Average | filed 2026-02-19, before the Régie in Oct-Dec 2026 | about 13 Canadian ¢/kWh | 0.092 | R-HQ-DC, R-BLG | Not approved yet. New loads of 5 MW or more need ministerial authorisation |
| Manitoba / British Columbia / Alberta | Same 50 MW profile | 2025-04-01 | Winnipeg 5.09, Vancouver 6.72, Calgary 7.99 Canadian ¢ | 0.035 / 0.047 / 0.056 | R-HQ25 | primary (Hydro-Québec compilation) |
| US cities, same 50 MW profile | Seattle / Portland / Houston / Chicago / New York / San Francisco | 2025-04-01 | 12.16 / 12.35 / 12.90 / 9.25 / 22.88 / 23.88 Canadian ¢ | 0.085 / 0.086 / 0.090 / 0.064 / 0.159 / 0.166 | R-HQ25 | Hydro-Québec's estimate from posted tariffs. Real contracts in competitive markets such as Houston can be lower |
| Iceland (Landsvirkjun) | Average price to industrial users (smelters, silicon plants, data centres), **excluding transmission** | 2025 (2024: 29.9) | 31.1 USD/MWh | 0.031 + transmission (not found) | R-LV | primary. Landsvirkjun says data-centre customers are shifting toward AI |
| Japan | Extra-high-voltage (特別高圧) average unit price, all retailers, sales revenue ÷ kWh | May / Jun / Jul 2026 | ¥17.45 / 17.85 / 18.43 per kWh | 0.110 / 0.112 / 0.116 | R-EGC | primary data, my calculation. 2025 not retrieved (site blocked bulk download). High voltage (高圧) is about ¥22.7-22.8 |
| Singapore | Wholesale price (USEP), monthly-average mean | 2025; Jan-Sep 2026 | S$116.6/MWh; S$220.3/MWh (Sep 2026: S$411.7) | 0.089; 0.171 (Sep: 0.320) | R-SG-USEP | primary data, my averages. Excludes network charges |
| Singapore | Regulated low-tension tariff before GST (energy 22.18 + network 6.10 + other 0.31) | Q4 2026 | 28.59 S¢/kWh | 0.222 | R-SG-TARIFF | primary. Data centres buy at high or extra-high tension from retailers or the market, so network cost is lower. High-tension rates not found |
| Malaysia (TNB, Peninsular) | New ultra-high-voltage class, effective average for data centres | tariff from 2025-07-01 | about 60 sen/kWh (base tariff 45.40) | 0.140 (2025 rate) to 0.147 (Nov 2026 rate) | R-MY | **Analyst estimate**, not an official schedule. New data-centre load charge MYR 89.64/kW [DT-MY, section 4] |
| Saudi Arabia (SEC) | Industrial, transmission or distribution connected | 2025-26 | 18 halalas + 2 halalas surcharge for "non-eligible" establishments from 2025-05-28 = 20 halalas/kWh; 23 halalas from 2027-01-01 | 0.053; 0.061 from 2027 | R-SA | Reported. Page bodies could not be fetched; figures from search snippets of SEC and Saudi Gazette pages |
| China, western provinces (Gansu, Guizhou, Inner Mongolia) | Data-centre power after local subsidies of up to 50% for **domestic-chip** data centres | from Nov 2025 | about RMB 0.4/kWh. Western industrial prices are about 30% below coastal | about 0.056 (as reported) | R-CN, R-ASPI | Press reports of a Financial Times story (weak). Utilisation of some western data centres is 20-30% [R-ASPI] |
| India | Industrial or high-tension tariffs | FY2025-26 | Maharashtra industrial about ₹8.32/unit (reported political statement). Tamil Nadu high-tension ₹7.50/kWh energy + ₹608/kVA-month (vendor blog) | about 0.095 / 0.086 + demand (derived) | R-IN | weak. Official CEA compendium not retrieved |
| Global small-business benchmark (GlobalPetrolPrices) | "Business" price including network, taxes and fees, about 1 GWh a year | March 2026 | see Table 1d | | R-GPP | **weak, secondary.** It overstates large-load prices: US $0.151 against EIA's 2026 industrial 9.14¢ |

### Table 1d. Fallback: GlobalPetrolPrices "business" prices, March 2026 (USD/kWh, as published)

Use these only for ranking. In the US the series runs about 1.65 times EIA's industrial price.

| Country | Business price | Local | Note |
|---|---|---|---|
| Ethiopia | 0.017 | ETB 2.711 | Subsidised domestic tariff. Rates in foreign-investor contracts not found |
| Paraguay | 0.053 | PYG 334.8 | Hydro (Itaipú, Yacyretá). Large-consumer (ANDE high-voltage) tariff not found |
| Saudi Arabia | 0.074 | SAR 0.277 | Commercial-type price. The industrial rate is 20 halalas (Table 1c) |
| Kazakhstan | 0.093 | KZT 43.24 | |
| UAE | 0.110 | AED 0.405 | Abu Dhabi and Dubai large-user rates not found (DEWA page refused the fetch) |
| India | 0.111 | INR 10.28 | |
| Malaysia | 0.114 | MYR 0.473 | Data centres pay the new ultra-high-voltage class (Table 1c) |
| China | 0.119 | CNY 0.791 | National average. East and west differ (Table 1c) |
| South Korea | 0.132 | KRW 173.87 | KEPCO industrial-tariff page did not respond. Greater Seoul caps new data centres at 10 MW [CBRE-APAC-PR, section 4] |
| Brazil | 0.134 | BRL 0.757 | Free-market (ACL) large-consumer prices not found |
| USA | 0.151 | | Compare EIA industrial 2026 YTD 0.091 |
| Japan | 0.176 | JPY 28.26 | Compare extra-high-voltage ¥17.5-18.4 = $0.11-0.12 (Table 1c) |
| Chile | 0.189 | CLP 193.96 | Unregulated-customer contract prices not found |

The same site's 2023-2026 averages put Qatar at $0.036, Kuwait $0.071, Oman $0.187, Iceland $0.088 and Norway $0.117 [R-GPP]. These are small-business figures, not large-load ones.

### Table 1e. Places a US company could not legally pay, or ship advanced GPUs to, without a licence

This is a flag list for the cost model, not legal advice.

| Place | Constraint | Source |
|---|---|---|
| Iran | Comprehensive embargo. US persons may not export, sell or supply goods, technology or services to Iran | S-IR (31 CFR 560.204) |
| Russia, Belarus | Broad Commerce licence requirements on items subject to the EAR (15 CFR 746.8), on top of the CCL. OFAC sanctions also apply (not detailed here) | S-RU |
| China, Macau, and Country Group D:5 (US arms-embargoed countries) | Licence required for advanced-computing items, including ECCN 3A090 and 4A090 chips and computers (15 CFR 742.6(a)(6)) | S-AC |
| Other destinations in Country Groups D:1 and D:4 (not also in A:5 or A:6) | The October 2023 rule extended the advanced-computing licence requirement to them, citing diversion to China. I believe this covers the Gulf states and Kazakhstan, but **I did not fetch the country-group table, so membership is unverified.** Gulf deployments in 2025-26 went ahead under licences (not verified here) | S-FR2023 |
| China (practical) | Chinese local power subsidies (about RMB 0.4/kWh) are only for data centres using domestic chips. Nvidia-based sites are not eligible | R-CN, R-ASPI |
| Gulf (risk, not sanctions) | The 2026 Middle East conflict cut about 20% of global LNG supply (IEA). Price and security risk for Gulf and gas-importing sites | R-IEA-MYU26 |
| Not barred, as far as found | Canada, Nordics, Iceland, EU, UK, Japan, Singapore, India, Brazil, Chile, Paraguay, Ethiopia: no US sanctions bar found in this pass. Malaysia reportedly added its own permit for US-origin AI chips in July 2025 (not verified) | |

## 2. Wholesale spot prices and hourly variation

### How these figures were made

- **Quoted figures.** Where a market monitor, regulator or exchange publishes an annual figure, it is quoted.
- **Derived figures.** These were computed from official interval data downloaded on 2026-12-11:
  - ERCOT real-time hub prices;
  - CAISO OASIS day-ahead prices;
  - Energy-Charts (SMARD's data, CC BY 4.0);
  - the Nord Pool data portal;
  - AEMO 5-minute prices;
  - JEPX spot CSVs.
- **Checks against official figures:**
  - Germany 2024 matches the Bundesnetzagentur exactly (€78.51/MWh, 457 negative hours, 41 hours above €300).
  - Germany 2025: €89.33 against the official €89.32, and 576 against 573 negative hours. The gap comes from 15-minute prices since 2025-10-01.
  - The Nordic area averages equal Nord Pool's own yearly figures.
- **Daily spread** is the highest minus the lowest hourly price in a local calendar day (half-hourly for JEPX). The table gives the median day, with the mean in brackets. 15-minute prices give wider spreads (Germany 2026: €181 against €159 hourly).
- **Left out.** Hourly figures for Spain and for SE1-SE3 and Finland are not shown: the only interval data at hand for them carried a licence for internal use. The Nordic zones' annual averages are Nord Pool's own (N1); OMIE's official Spain figures were not found.

### Table 2a. Wholesale averages, spreads, negative hours, caps and spikes

| Market | 2024 average | 2025 average | 2026 YTD | Daily max−min, median (mean) | Negative or zero prices | Caps and spikes | Source |
|---|---|---|---|---|---|---|---|
| ERCOT, system-wide load-weighted real-time | $31.91/MWh = $0.032/kWh; all-in $34 | $36.94 = $0.037; all-in $38 | n/a | Hub average: $45.6 ($98.6) 2024; $50.2 ($76.9) 2025; $40.8 ($66.8) 2026 | Hub average below $0: 2.4% / 2.6% / 2.1% of 15-min intervals | Offer cap $5,000/MWh ($2,000 once the peaker net margin trigger is hit). Hours above $1,000: 8.0 / 2.2 / 1.0. Above $100: 159 / 218 / 197. Shortage pricing (ORDC) active 161 h (2024), 57 h (2025) | E1-E4 |
| ERCOT hub average, time-weighted (derived) | $26.83 | $32.49 | $32.03 (to Dec 5) | as above | as above | Highest 15-min price: $4,981 / $3,553 / $1,281 | E4 |
| ERCOT West | Zone, load-weighted: $35.33 | $41.59 (without adders) | Hub, time-weighted: $30.56 | West hub: $56.7 / $58.5 / $47.4 | West hub: 10.0% / 7.6% / 12.7%. Panhandle hub: 23.0% / 19.9% / 16.6% | West has the most negative intervals and the most spikes (market monitor) | E1, E2, E4 |
| CAISO | California 15-min load-weighted: $41.1. Day-ahead: SP15 $32.68, NP15 $40.67 | $38.32. SP15 $32.22, NP15 $38.23 | n/a | SP15: $53.0 ($65.5) 2024; $43.3 ($44.8) 2025. NP15: $36.0 / $33.9 | Day-ahead intervals: 8.8% → 7.1%. SP15 hours: 13.3% / 11.1% | Bid cap $1,000 ($2,000 under FERC Order 831 triggers). 2025: almost no day-ahead intervals above $250 | C1-C3 |
| PJM, real-time load-weighted LMP | $33.74 | $50.73 (+50%) | n/a | Not computed. Standard deviation: $27.54 (2024), $58.74 (2025) | not found | n/a | PJM-SOM |
| PJM total wholesale price (energy + capacity + transmission) | $55.52 | $82.67 | n/a | n/a | n/a | Capacity rose from $3.61 to $13.09/MWh | PJM-SOM |
| Germany (DE-LU) day-ahead | €78.51 = $0.085/kWh | €89.32 = $0.101 | €130.25 (to Dec 10) = $0.144 | €96.9 (111.2); €112.5 (124.1); €147.8 (159.0) | 457 h; 573 h; 475 h | Hours above €300: 41 / 40 / 253. Highest hour: €936 / €583 / €937. Lowest: −€135 / −€250 / −€499 | G1-G3, X1 |
| Netherlands day-ahead | €77.29 | €86.82 | €129.99 | €107.1 (113.0); €116.1 (123.2); €148.4 (157.6) | 458 / 584 / 405 h | Hours above €300: 34 / 20 / 241 | X1 |
| France day-ahead | €58.02 | €61.08 | €105.92 | €76.0; €86.0; €131.3 | 352 / 513 / 574 h | Hours above €300: 0 / 1 / 194 | X1 |
| Nordic system price | €36.07 | €39.70 | €87.25 | €29.2; €48.0; €92.6 | n/a | n/a | N1 |
| NO2 (southern Norway) | €50.13 = $0.054 | €65.40 = $0.074 | €123.31 = $0.136 | €38.1; €52.2; €68.7 | 206 / 36 / 57 h | Highest: €898 / €493 / €624 | N1, X1 |
| SE1 (northern Sweden) | €25.05 = $0.027 | €16.71 = $0.019 | €42.90 = $0.047 | not shown | not shown | not shown | N1 |
| SE2 | €24.64 | €16.53 | €44.37 | not shown | not shown | not shown | N1 |
| SE3 (Stockholm) | €35.77 | €46.23 | €82.47 | not shown | not shown | not shown | N1 |
| Finland | €45.57 | €40.48 | €59.37 | not shown | not shown | not shown | N1 |
| Australia, South Australia (5-min, time-weighted) | A$100.11 = $0.066 | A$86.73 = $0.056 | A$77.57 (Jan-Nov) | A$225 (547); A$210 (391); A$143 (342) | Below zero: 25.0% / 30.3% / 24.9% of intervals. Q4 2025: 48.4% (AEMO) | Highest observed: A$17,500 (2024), A$20,300. Intervals above A$5,000: 181 / 139 / 65. Floor −A$1,000 | A1, A2 |
| Australia, New South Wales | A$131.02 | A$103.32 | A$81.52 | A$210; A$188; A$88 | 7.8% / 14.3% / 3.8% | Intervals above A$5,000: 233 / 144 / 31 | A1 |
| Australia, Victoria | A$82.13 | A$77.89 | A$53.79 | A$203; A$174; A$110 | 21.1% / 24.0% / 20.8% | Intervals above A$5,000: 60 / 88 / 3 | A1 |
| Japan JEPX system price (fiscal year April-March) | FY2024 ¥12.29/kWh = $0.081 | FY2025 ¥11.06 = $0.074 | FY2026 (to Dec 12) ¥19.15 = $0.120 | ¥10.6; ¥9.7; ¥18.3 per kWh | No negative prices. Half-hours at the ¥0.01 floor: 2.4% / 1.5% / 2.4% (Kyushu 6.7% / 5.6% / 7.8%) | Highest: ¥45.01 / ¥37.51 / ¥50.01 (Hokkaido area ¥105 in FY2026) | J1 |
| JEPX Tokyo area | ¥13.66 | ¥12.45 | ¥22.93 | ¥9.0; ¥8.3; ¥20.0 | at the floor: 1.1% / 0.6% / 0.9% | Highest: ¥49.65 / ¥45.01 / ¥64.28 | J1 |
| India IEX day-ahead | not found | not found | not found | not found | n/a | n/a | n/a |

### Table 2b. Typical 2025 daily spread in US dollars (median day; derived)

| Market | Spread ($/kWh) |
|---|---|
| South Australia | 0.136 |
| Germany | 0.127 |
| New South Wales | 0.121 |
| NO2 | 0.059 |
| JEPX Tokyo | 0.055 |
| ERCOT hub average | 0.050 |
| SP15 | 0.043 |

In Germany and South Australia the typical day's spread is larger than the average price. The IEA counts 6% of hours with negative prices in 2025 across France, Germany, the Netherlands and Spain [R-IEA-E26].

### Late-2026 fuel-price shock (derived monthly averages)

| Market | Oct 2026 | Nov 2026 | Dec 2026 (to Dec 10) |
|---|---|---|---|
| Germany | €169/MWh | €237 | €303 |
| NO2 | n/a | €212 | €232 |
| JEPX system price | ¥22.5/kWh | ¥28.9 | n/a |

- ERCOT and the NEM did not rise.
- SMARD attributes the Q2 2026 rise mainly to gas prices, and ties the March 2026 gas spikes to the Iran conflict [G2, G3].
- Why Q4 rose is not researched.
- For cost anchors, 2025 is the cleaner base year. Treat 2026, especially Q4, as a fuel-price stress case.

### What a flat 24/7 data-centre load actually captures

1. **A flat load pays the time-weighted average.** That is below the load-weighted average, because system load peaks when prices do:
   - ERCOT 2025: time-weighted hub $32.49 against the load-weighted $36.94 (about 12% lower; the two are aggregated differently) [E2, E4].
   - South Australia 2025: 26% lower. New South Wales: 15% lower [A1].
2. **Most large buyers never see the spot price.** "Only a small share of the power produced in ERCOT is settled in the real-time market" [E2]. Fixed-price retail contracts and PPAs hedge the hourly swings away, so the variation shows up only in the hedge premium.
3. **Curtailing the dearest hours saves this much on the energy price** (2025, energy only, derived):

| Market | Cut dearest 1% of hours (~88 h) | Cut dearest 10% |
|---|---|---|
| Germany | 2.5% (≈ $0.0025/kWh) | 11% (≈ $0.011/kWh) |
| NO2 | 2.4% | 10.9% |
| SP15 | 1.4% | 9.8% |
| NP15 | 1.1% | 7.3% |
| ERCOT hub | 6.4% ($0.0021/kWh) | 21% ($0.0070/kWh) |
| ERCOT hub, 2024 | 15.5% | 31.6% |
| New South Wales | 20% | 33% |
| South Australia | 24% (≈ $0.0136/kWh) | 43% (≈ $0.024/kWh) |

4. **ERCOT's transmission charge is the bigger lever.** Charges allocated by the four summer peak intervals (4CP) are worth about $8-9/MWh. The market monitor says some data centres and miners "game" this. Large flexible loads cut up to 75% of their use when prices exceed $1,000/MWh [E1, E2].
5. **For GPUs, curtailing rarely pays.** It pays only when the hour's price exceeds the hourly value of the work. For example, a 1 kW GPU slot whose output is worth $2 an hour breaks even at $2,000/MWh (an illustrative assumption, not a sourced figure). In 2025:
   - the ERCOT hub was above $1,000/MWh for only 2.2 hours;
   - South Australia had 139 five-minute intervals above A$5,000 (about $3,225/MWh), roughly 11.6 hours;
   - Germany's day-ahead price never passed €583/MWh.

   A busy GPU fleet therefore captures almost none of the hourly variation. Only deferrable or low-value work captures it, which is also what the curtailment evidence in Table 3e shows: Duke's 0.25-1% curtailment headroom and Emerald AI's 25% for 3 hours.
6. **No external study** quantifying the gain from flexible data centres or miners was found. The figures above are computed from primary data.

### Per-claim notes for section 2

All accessed 2026-12-11.

**ERCOT**

- **E1.** Potomac Economics, *2024 State of the Market Report* (ERCOT IMM), PDF dated 2025-05-30. https://potomaceconomics.com/wp-content/uploads/2025/06/2024-State-of-the-Market-Report.pdf
  - Zone averages: ERCOT $31.91, Houston $29.58, North $29.96, South $34.34, West $35.33/MWh.
  - "The all-in cost of electricity fell roughly 52% from almost $70 per MWh in 2023 to $34 per MWh in 2024."
  - The offer cap falls "from $5,000 per MWh to $2,000 per MWh for the remainder of that year" once peaker net margin passes $315,000/MW-year.
  - "In 2024, the ORDC was active for only 161 hours."
  - "The data indicate that LFLs reduce their consumption by as much as 75% when system lambda exceeds $1,000 per MWh."
- **E2.** Potomac Economics, *2025 State of the Market Report for ERCOT*, PDF dated 2026-05-31. https://www.potomaceconomics.com/wp-content/uploads/2026/06/2025-State-of-the-Market-Report-for-ERCOT.pdf
  - "The all-in cost of electricity increased 13.8% from almost $34 per MWh in 2024 to $38 per MWh in 2025."
  - "The West Zone continued to have the highest average energy price in 2025, excluding adders, at $41.59 per MWh"
  - "Price spikes occurred 40% less often in 2025 than in 2024."
  - "Only a small share of the power produced in ERCOT is settled in the real-time market."
  - 4CP transmission charges "have ranged from $8 to $9 per MWh in inflation-adjusted terms since 2021."
  - "some loads, including data centers and cryptocurrency mines, can operate strategically to game their transmission cost allocation."
- **E3.** The market monitor's overview for ERCOT's Technical Advisory Committee, 2026-08-13. https://www.ercot.com/files/docs/2026/08/06/2026-08-SoM-for-TAC-JDMc.pdf
  - "Shortage pricing from the Operating Reserve Demand Curve (ORDC) was $0.02/MWh on average for the year, the lowest since the ORDC was implemented."
- **E4.** ERCOT, Historical RTM Load Zone and Hub Prices (report 13061): 2024, 2025, and 2026 to December 5. File list: https://www.ercot.com/misapp/servlets/IceDocListJsonWS?reportTypeId=13061. All figures from it are derived.

**CAISO**

- **C1.** CAISO Department of Market Monitoring, *2024 Annual Report on Market Issues and Performance*, 2025-08-07. https://www.caiso.com/documents/2024-annual-report-on-market-issues-and-performance-aug-07-2025.pdf
  - "day-ahead market prices averaged $41/MWh."
- **C2.** CAISO DMM, *2025 Annual Report*, June 2026. https://www.caiso.com/documents/2025-annual-report-on-market-issues-and-performance.pdf
  - "In the day-ahead market, the frequency decreased from 8.8 percent to 7.1 percent compared to the previous year."
  - "with nearly no intervals exceeding $250/MWh in the day-ahead market."
  - Total wholesale cost "about $42/MWh, in 2025."
- **C3.** CAISO OASIS day-ahead prices, SP15 and NP15 trading hubs. https://oasis.caiso.com/oasisapi/SingleZip?queryname=PRC_LMP&market_run_id=DAM&version=12. All figures from it are derived.

**PJM**

- **PJM-SOM.** Monitoring Analytics, *2025 Annual State of the Market Report* presentation to the PJM Members Committee, 2026-04-24. https://www.pjm.com/-/media/DotCom/committees-groups/committees/mc/2026/20260424-special/2025-annual-state-of-the-market-report-for-pjm.pdf
  - "Load Weighted Average Real Time LMP ($/MWh) $33.74 $50.73 50.4%"
  - Total price $55.52 → $82.67/MWh: energy $32.59 → $49.28, capacity $3.61 → $13.09, transmission $17.73 → $18.53.

**Germany**

- **G1.** Bundesnetzagentur press release, 2026-01-05. https://www.bundesnetzagentur.de/SharedDocs/Pressemitteilungen/EN/2026/20260104_SMARD.html
  - "The average day-ahead wholesale electricity price in 2025 was 89.32 euros per megawatt hour."
  - "Negative wholesale prices were recorded in 573 out of a total of 8,760 hours in 2025, compared with 457 out of 8,784 hours in 2024."
- **G2.** SMARD, Q1 2026. https://www.smard.de/page/en/topic-article/5892/220422/net-export-of-electricity-in-the-first-quarter
  - "€102.17/MWh, down 8.7% on Q1 2025."
- **G3.** SMARD, Q2 2026, 2026-08-03. https://www.smard.de/page/en/topic-article/5892/221078/slight-increase-in-generation-and-consumption
  - "The main reason for the development was the large increase in wholesale gas prices."

**Other European markets**

- **X1.** Energy-Charts (Fraunhofer ISE) price API, e.g. https://api.energy-charts.info/price?bzn=DE-LU&start=2025-01-01&end=2025-12-31. All figures from it are derived.
  - Germany, France, Netherlands and NO2 data: "CC BY 4.0 … from Bundesnetzagentur | SMARD.de".
  - Spain's and the Swedish and Finnish zones' interval data, licensed for internal use only, are not used here.
- **N1.** Nord Pool data portal, day-ahead aggregate prices in EUR (2024, 2025, and 2026 updated 2026-12-11). https://dataportal-api.nordpoolgroup.com/api/AggregatePrices?year=2025&market=DayAhead&deliveryArea=SYS,NO2,SE1,SE2,SE3,FI&currency=EUR
  - The system price is the mean of daily values, because the portal's yearly field is empty.

**Australia**

- **A1.** AEMO aggregated price and demand data (5-minute), January 2024 to November 2026, e.g. https://www.aemo.com.au/aemo/data/nem/priceanddemand/PRICE_AND_DEMAND_202501_SA1.csv. All figures from it are derived.
- **A2.** AEMO, *Quarterly Energy Dynamics Q4 2025*, January 2026. https://www.aemo.com.au/-/media/files/major-publications/qed/2025/qed-q4-2025.pdf
  - "South Australia recorded the highest occurrence of negative prices at 48.4% of all intervals in the quarter."

**Japan**

- **J1.** JEPX spot market summary CSVs, FY2024-FY2026. https://www.jepx.jp/electricpower/market-data/spot/
  - Figures are derived as simple means of the 48 half-hours. JEPX's official fiscal-year averages were not fetched.

**Not found for section 2:**
- India IEX annual averages (IEX and CERC pages failed; no searches left).
- PJM daily spreads, negative-price share and offer cap.
- Nord Pool's official annual system price.
- OMIE's official Spain figures.
- JEPX's official fiscal-year averages.
- The NEM cap and floor rule values (observed extremes shown instead).
- Why European and Japanese prices rose in Q4 2026.
- CAISO 2026 YTD.
- ERCOT's 2025 Houston, North and South zones.

## 3. What data centres actually pay compared with wholesale

### Table 3a. Layers on top of wholesale: Eurostat's split of the large-user price (2025, annual, band IG, EUR/kWh)

Total excluding VAT = energy and supply + network + non-VAT taxes and levies [P22].

| Country | Energy and supply | Network | Taxes excl. VAT | Total excl. VAT | USD/kWh (derived) | Network + tax share |
|---|---|---|---|---|---|---|
| EU-27 | 0.0837 | 0.0166 | 0.0139 | 0.1142 | 0.129 | 27% |
| Germany | 0.0899 | 0.0300 | 0.0258 | 0.1457 | 0.165 | 38% |
| Ireland | 0.1435 | 0.0304 | 0.0033 | 0.1772 | 0.200 | 19% |
| Netherlands | 0.0782 | 0.0182 | 0.0038 | 0.1002 | 0.113 | 22% |
| Spain | 0.0832 | 0.0046 | 0.0028 | 0.0906 | 0.102 | 8% |
| France | 0.0591 | 0.0055 | 0.0008 | 0.0654 | 0.074 | 10% |
| Italy | 0.0989 | 0.0107 | 0.0117 | 0.1213 | 0.137 | 18% |
| Denmark | 0.0864 | 0.0261 | 0.0011 | 0.1136 | 0.128 | 24% |
| Poland | 0.0710 | 0.0347 | 0.0651 | 0.1708 | 0.193 | 58% |
| Sweden | 0.0538 | 0.0063 | 0.0005 | 0.0606 | 0.069 | 11% |
| Norway | 0.0358 | 0.0041 | 0.0000 | 0.0399 | 0.045 | 10% |
| Finland | confidential | | | | | |

How this differs from Table 1b. The bi-annual series (nrg_pc_205, "excluding VAT and other recoverable taxes") nets out taxes some users can recover. This annual components series counts them in. For Germany the gap is €0.1323 against €0.1457 in 2025. A data centre cannot recover Germany's electricity tax, so the components figure is closer to what one pays. Band IF totals excluding VAT in 2025, EUR/kWh: Germany 0.1574, Ireland 0.1827, Netherlands 0.1300, Spain 0.1002, France 0.0764, Sweden 0.0710, Finland 0.0467, Norway 0.0454, EU 0.1258.

### Table 3b. Specific layers and rules for large loads

| Layer | Where | Value | Source |
|---|---|---|---|
| Capacity (PJM RTO auction clearing price) | PJM | 2024/25: $28.92/MW-day. 2025/26: $269.92. 2026/27: $329.17. 2027/28: $333.44 (cap). 2028/29: $325.00 (cap). Flat-load equivalent (÷24, derived): $1.21, $11.25, $13.72, $13.89, $13.54/MWh | P1 |
| Capacity, Dominion zone | PJM DOM | 2025/26: $444.26/MW-day, about $18.51/MWh (derived) | P2 |
| New large-load class GS-5 (take-or-pay) | Dominion Virginia, from 2027-01-01 | Loads of 25 MW or more with a load factor of at least 75%. 14-year contract. Minimum bills: 85% of contracted demand for distribution and for transmission, 60% for generation | P4 |
| Data-centre tariff | AEP Ohio (PUCO, 2025-07-09) | New data centres over 25 MW pay at least 85% of contracted demand, for up to 12 years including a 4-year ramp | P5 |
| Large-load rule | Georgia Power (PSC, 2025-01-23) | Loads over 100 MW: contracts of up to 15 years (was 5), minimum bills | P6 |
| Large-load law | Texas SB 6 (2025) | Loads of 75 MW or more: study fee of at least $100,000. Loads interconnected after 2025-12-31 must be curtailable in firm load shed | P7 |
| Transmission (4CP) | ERCOT | Charges allocated by the four summer peak intervals "have ranged from $8 to $9 per MWh". Loads that avoid the peaks avoid them, and data centres and miners do | E2 |
| Total wholesale price (energy + capacity + transmission) | PJM | 2025: $82.67/MWh, of which energy $49.28, capacity $13.09, transmission $18.53 (2024: $55.52) | PJM-SOM |
| All-in wholesale cost | ERCOT | $34/MWh (2024), $38 (2025) | E1, E2 |
| Transmission network charge | Germany 2026 (uniform transmission tariff, 2,500 hours a year or more) | Extra-high voltage: €53.06/kW-year + 0.69 ct/kWh, about 1.30 ct/kWh for a flat load ($0.0143, derived). This is after a €6.5bn federal subsidy. 2027: 3.54 ct/kWh with the subsidy, 6.52 without | P9, P10 |
| Steady-load discount (§19(2) StromNEV) | Germany | A load running 7,000 hours a year or more, over 10 GWh, pays as little as 20% of the published charge (15% at 7,500 h, 10% at 8,000 h). The rule expires at the end of 2028; existing users are covered to 2031 (interim position) | P12, P13 |
| Electricity tax | Germany 2026 | 2.05 ct/kWh for non-manufacturing users, which includes data centres ($0.0227, derived). Manufacturing pays the EU minimum, 0.05 ct/kWh | P15 |
| Levy exemptions (BICS) | UK, from April 2027 | Manufacturers are exempt from 50-100% of RO, FiT and Capacity Market costs. Data centres are excluded | P16 |
| Electricity tax | Sweden | Data centres lost their reduced rate on 2023-07-01. 2025 rate about 4.0 c€/kWh ($0.045, derived), about 3.1 in some northern municipalities; industry pays 0.05. 2026 rate unresolved (41.1 öre proposed, 36.0 reported) | P17, P18, P21 |
| Electricity tax | Norway 2026 | Data centres pay the standard 7.13 øre/kWh ($0.0074, derived). Industry pays 0.60 | P18, P20 |
| Electricity tax | Finland | Data centres moved from class II (0.05 c€/kWh) to class I (2.24 c€/kWh, $0.0248, derived) from 2026-07-01 | P18, P19 |

### Table 3c. Corporate PPA prices (generation only; the buyer still pays network, capacity and taxes)

| Index | Region | Technology | Period | Price | USD/kWh (derived) | Source |
|---|---|---|---|---|---|---|
| LevelTen market-averaged P25 | North America | solar / blended / wind | Q3 2025 | $59.77 / $67.23 / $74.69 per MWh | 0.060 / 0.067 / 0.075 | P23 |
| LevelTen market-averaged P25 | North America | solar / blended / wind | Q4 2025 | $61.67 / $67.70 / $73.77 | 0.062 / 0.068 / 0.074 | P24 |
| LevelTen P25 by ISO | ERCOT / CAISO / MISO / PJM / ISO-NE | solar | Q4 2025 | $49.00 / $62.00 / $64.95 / $81.03 / $115.00 | 0.049 / 0.062 / 0.065 / 0.081 / 0.115 | P25 |
| LevelTen market-averaged | North America | solar / blended / wind | Q2 2026 | $61.40 / $72.60 / $83.79 | 0.061 / 0.073 / 0.084 | P26 |
| LevelTen P25 (new "Market Index" method) | North America | solar / wind | Q3 2026 | $64.23 / $68.27 | 0.064 / 0.068 | P27 |
| LevelTen market-averaged | Europe | solar | Q4 2025 | €57.44 | 0.065 | P24 |
| LevelTen market-averaged | Europe | solar | Q2 2026 | €56.59 | 0.063 | P26 |
| LevelTen | Spain | solar / hybrid | Q3 2026 | €30.93 / €48 | 0.034 / 0.053 | P28 |
| LevelTen averages (not P25) | Ireland / Portugal | solar | Q3 2025 | €120.00 / €33.46 | 0.136 / 0.038 | P29 |

Caveats:
- LevelTen changed method in Q3 2026, so the series breaks there.
- P26's USD conversions imply 1.3227 USD per EUR, which looks wrong. I converted the EUR figures myself.
- These figures come from trade-press reports of LevelTen. LevelTen's own posts give only percentage changes.

### Table 3d. Nuclear deals for data centres (prices are rarely disclosed)

| Deal | MW | Term | Price | Source |
|---|---|---|---|---|
| Microsoft-Constellation, Crane (formerly TMI-1), September 2024 | about 835 | 20 years, online 2028 per the 2024 release | Not disclosed. Jefferies estimates $110-115/MWh; Morgan Stanley $98/MWh | P31, P32, P33 |
| Amazon-Talen, Susquehanna, restructured June 2025 | up to 1,920 | through 2042, about $18bn revenue at full quantity | Not disclosed. At least $63/MWh if flat at 1,920 MW for 17 years (derived floor); about $79/MWh with the ramp (derived, with assumptions) | P34 |
| Meta-Constellation, Clinton, June 2025 | 1,092 + 30 uprate | 20-year virtual PPA from June 2027 | Not disclosed. Jefferies estimates about $70/MWh | P33 |
| Google-NextEra, Duane Arnold restart, October 2025 | 615 | 25 years, online by Q1 2029 | Not disclosed | P35 |
| Google-Kairos, October 2024 | up to 500 | 2030-2035 | Not disclosed | P36 |
| Meta-Vistra / Oklo / TerraPower, January 2026 | up to 6.6 GW by 2035 | various | Not disclosed | P37 |

### Table 3e. Demand response and curtailment for AI loads

| Item | Date | What happened | Payment or benefit | Source |
|---|---|---|---|---|
| Google with Indiana Michigan Power and TVA | 2025-08-04 | First demand-response deals aimed at ML workloads, after an OPPD pilot that cut ML load in 3 grid events | Not disclosed | P38 |
| Google, 1 GW of demand response | 2026-03-19 | 1 GW of demand response in long-term utility contracts, adding Entergy Arkansas, Minnesota Power and DTE | Faster grid connection; no payment disclosed | P39 |
| Emerald AI in Phoenix (Oracle, NVIDIA, SRP, EPRI DCFlex) | May 2025; paper 2025-07-01 | 256 A100 GPUs ran 25% below their average base load for 3 hours, with 15-minute ramps and no SLA violations | Demonstration only | P40 |
| Duke, "Rethinking Load Growth" | 2025-02-11 | The US grid could add 76 GW of new load at 0.25% curtailment (85 h a year), about 98 GW at 0.5% (177 h), 126 GW at 1% (366 h) | Headroom without new capacity | P41 |
| Texas SB 6 | 2025 | ERCOT must procure demand reductions from loads of 75 MW or more on 24 hours' notice. Loads that curtail on price are barred from it | Through the procured service; no price set in law | P7 |
| PJM Board, large loads | 2026-01-16 | New loads of 50 MW or more that bring no generation get "connect and manage": they are curtailed before pre-emergency demand response, and they still pay capacity | None | P8 |
| PJM demand response in the capacity market | 2028/29 auction | About 7,000 MW cleared at $325/MW-day, about $118,600 per MW-year (derived) | The capacity price | P1 |

### Per-claim notes for section 3

All accessed 2026-12-11.

- **P1.** PJM, 2028/2029 Base Residual Auction report, 2026-07-14. https://www.pjm.com/-/media/DotCom/markets-ops/rpm/rpm-auction-info/2028-2029/2028-2029-bra-results-report.pdf
  - "For the 2028/2029 BRA, all prices cleared at the cap ($325.00). In the 2027/2028 BRA, the RTO cleared at the price cap of $333.44."
  - The auction total "does not equate to a total cost to load because load that is hedged through self-supply or bilateral contracts is not exposed".
- **P2.** PJM, 2025/2026 BRA report, 2024-07-30. https://www.pjm.com/-/media/DotCom/markets-ops/rpm/rpm-auction-info/2025-2026/2025-2026-base-residual-auction-report.pdf
  - Zonal prices "$466.35 and $444.26, respectively" (BGE, DOM).
- **P3.** PJM Inside Lines, 2027/28 results, 2025-12-17. https://insidelines.pjm.com/pjm-auction-procures-134479-mw-of-generation-resources/
  - "Nearly 5,100 MW of that increase is attributable to data center demand."
- **P4.** Virginia SCC final order PUR-2025-00058, 2025-11-25 (copy). https://npr.brightspotcdn.com/b6/ac/706130b64d2b8eee6a9832b97e48/20251125-virginiascc-dominionenergyruling.pdf
  - "The contract term shall be 14 years."
  - "minimum distribution charge of 85% contracted demand"
- **P5.** Utility Dive, 2025-07-10. https://www.utilitydive.com/news/Ohio-regulators-approve-aep-data-center-interconnection-rules/752690/
  - "The requirements would be in place for up to 12 years, including a 4-year ramp-up period."
- **P6.** Georgia PSC media advisory, 2025-01-23. https://psc.ga.gov/site/assets/files/8617/media_advisory_data_centers_rule_1-23-2025.pdf
  - "longer contract lengths (from 5-year contracts to 15-year contracts) and minimum billing requirements"
- **P7.** Texas SB 6, enrolled text. https://capitol.texas.gov/tlodocs/89R/billtext/pdf/SB00006F.pdf
  - "a flat study fee of at least $100,000"
  - "This subsection applies only to a load interconnected after December 31, 2025"
  - "prohibit participation by any large load customer that curtails in response to the wholesale price"
- **P8.** PJM Board letter, 2026-01-16. https://www.pjm.com/-/media/DotCom/about-pjm/who-we-are/public-disclosures/2026/20260116-pjm-board-letter-re-results-of-the-cifp-process-large-load-additions.pdf
  - "subject to curtailment prior to the deployment of pre-emergency Demand Response."
- **P9.** 50Hertz, 2026 price sheet (as of 2025-12-08). https://www.50hertz.com/xspProxy/api/staticfiles/50hertz-client/dokumente/vertragspartner/netzkunden/netzzugang/251205_finales%20preisblatt%2050hertz%202026.pdf
  - "Dieser Zuschuss in Höhe von 6,5 Milliarden Euro wurde von der Bundesregierung beschlossen" ("The federal government decided this €6.5bn subsidy").
- **P10.** German federal government, 2026-12-07. https://www.bundesregierung.de/breg-de/aktuelles/niedrigere-netzentgelte-2382396
  - "Ohne den Zuschuss würde es um fast das Doppelte (auf 6,52 Cent pro kWh) steigen." ("Without the subsidy it would almost double, to 6.52 cents per kWh"; this refers to 2027.)
- **P12.** §19 StromNEV. https://www.gesetze-im-internet.de/stromnev/__19.html
  - "10 Prozent des veröffentlichten Netzentgeltes, im Falle einer Benutzungsstundenzahl von mindestens 8 000 Stunden im Jahr" ("10 percent of the published network charge, for at least 8,000 hours of use a year").
- **P13.** innobu, updated 2026-08-28. https://www.innobu.com/en/articles/industrial-network-charges-flexibility-reform-2026.html
  - "for existing customers the baseload rule is extended until 31 December 2031."
- **P14.** BNetzA, §19 StromNEV surcharge: 1.559 ct/kWh in 2026. https://www.bundesnetzagentur.de/SharedDocs/A_Z_Glossar/P/Par19_StromNEV_Umlage.html?nn=689064
- **P15.** DIHK, 2026-11-20. https://www.dihk.de/de/newsroom/warum-die-stromsteuer-dauerhaft-sinken-muss-187970
  - "beträgt die Stromsteuer Stand November 2026 noch 2,05 Cent je Kilowattstunde" ("as of November 2026 the electricity tax is still 2.05 cents per kWh").
- **P16.** techUK, 2026-04-16. https://www.techuk.org/insights/policy-views/uk-government-publishes-its-response-to-the-british-industrial-competitiveness-scheme-consultation
  - "digital infrastructure has not been included in the BICS scheme."
- **P17.** Skatteverket, 2022-12-16. https://skatteverket.se/foretag/skatterochavdrag/punktskatter/nyheterinompunktskatter/2022/nyheterinompunktskatter/slopadskattenedsattningfordatorhallar.5.1997e70d1848dabbac93896.html
  - "Från den 1 juli 2023 slopas skattenedsättningen för energiskatt på el som förbrukas i datorhallar." ("From 1 July 2023 the energy-tax reduction for electricity used in data halls is abolished.")
- **P18.** Finnish government bill RP 156/2025, 2025-10-23. https://api.eduskunta.fi/documents/sv/A925EEDF-2277-49A1-B2A5-F0DC65C7434D.pdf
  - Finland: "där skatten är 2,24 cent per kilowattimme" ("where the tax is 2.24 cents per kWh").
  - Sweden: about 4.0 c€/kWh ("kring 4,0 cent").
  - Norway: "Norge slopade möjligheten till lägre elskatt för datorhallar år 2023" ("Norway removed the lower electricity tax for data halls in 2023").
- **P19.** IEA policy database, 2026-05-26. https://www.iea.org/policies/21053-lowering-electricity-tax-level-of-class-ii
  - "In December 2025, Finland adopted legislation excluding data centres from electricity tax class II from 1 July 2026."
- **P20.** Skatteetaten (Norway): standard rate "7.13 øre per kWh"; reduced "0.60 øre per kWh" (2026). https://www.skatteetaten.no/en/business-and-organisation/vat-and-duties/excise-duties/about-the-excise-duties/electrical-power-tax
- **P21.** Swedish government memo, 2025-05-19. https://regeringen.se/rattsliga-dokument/departementsserien-och-promemorior/2025/05/sankt-energiskatt-pa-el/
  - "skattesatsen för 2026 fastställs till 41,1 öre per kilowattimme" ("the tax rate for 2026 is set at 41.1 öre per kWh"). Other reports say 36.0 öre (unresolved).
- **P22.** Eurostat nrg_pc_205_c, price components for non-household consumers, annual. Dataset updated 2026-10-16. https://ec.europa.eu/eurostat/api/dissemination/statistics/1.0/data/nrg_pc_205_c?format=JSON&lang=EN&time=2025&geo=DE&currency=EUR
- **P23.** PV Tech, 2025-10-15. https://www.pv-tech.org/north-american-solar-ppa-prices-up-4-q3-amid-policy-headwinds/
  - "reaching US$74.69/MWh, US$67.23/MWh and US$59.77/MWh, respectively"
- **P24.** PV Tech, 2026-02-02. https://www.pv-tech.org/north-american-solar-ppa-prices-climb-us61-67-mwh-european-prices-continue-fall/
  - "the average market-averaged price of a solar PPA reached €57.44/MWh"
- **P25.** pv magazine USA, 2026-01-30 (table of P25 solar prices by ISO). https://pv-magazine-usa.com/2026/01/30/uncertainty-looms-as-solar-ppa-prices-climb-for-second-straight-quarter/
- **P26.** PV Tech, 2026-07-23. https://www.pv-tech.org/solar-ppa-prices-buck-trends-increasing-europe-falling-north-america-q2-2026/
  - "reached €56.59/MWh"
- **P27.** pv magazine USA, 2026-11-04. https://pv-magazine-usa.com/2026/11/04/solar-ppa-prices-rose-in-q3-as-section-232-tariffs-began-to-take-effect-reports-levelten/
  - "The benchmark P25 (25th percentile) prices for Q3 2026 were listed as $64.23/MWh for solar and $68.27/MWh for wind."
- **P28.** PV Tech, 2026-10-23. https://www.pv-tech.org/european-solar-ppa-prices-up-0-4-europe-4-9-us/
- **P29.** PV Tech, 2025-10-23. https://www.pv-tech.org/european-solar-ppa-prices-fall-below-35-mwh-q3-2025/
  - "ranging from €120.00/MWh in Ireland to €33.46/MWh in Portugal"
- **P31.** Constellation, 2024-09-20. https://www.constellationenergy.com/news/2024/Constellation-to-Launch-Crane-Clean-Energy-Center-Restoring-Jobs-and-Carbon-Free-Power-to-The-Grid.html
  - "a 20-year power purchase agreement with Microsoft"
- **P32.** Reuters via ThePrint, 2024-09-24. https://theprint.in/tech/microsoft-may-pay-constellation-premium-in-three-mile-island-power-agreement-jefferies-says/2281116
  - "Microsoft might pay Constellation about $110-$115 per megawatt hour (MWh)"
- **P33.** Utility Dive, 2025-06-12. https://www.utilitydive.com/news/meta-constellation-ppa-could-be-first-of-many-deals-for-existing-reactors/750567/
  - "Constellation did not disclose the price."
- **P34.** Utility Dive, 2025-06-11. https://www.utilitydive.com/news/talen-amazon-aws-susquehanna-nuclear-data-centert/750440/
  - "Talen expects to earn about $18 billion in revenue over the life of the contract at its full quantity"
- **P35.** NextEra, 2025-10-27. https://investor.nexteraenergy.com/news-and-events/news-releases/2025/10-27-2025-203948689
  - "a 25-year agreement for Duane Arnold's energy"
- **P36.** Google, 2024-10-14. https://blog.google/outreach-initiatives/sustainability/google-kairos-power-nuclear-energy-agreement/
  - "up to 500 MW of new 24/7 carbon-free power"
- **P37.** Meta, 2026-01-09. https://about.fb.com/news/2026/01/meta-nuclear-energy-projects-power-american-ai-leadership/
  - "supporting up to 6.6 GW of new and existing clean energy by 2035."
- **P38.** Google, 2025-08-04. https://blog.google/inside-google/infrastructure/how-were-making-data-centers-more-flexible-to-benefit-power-grids/
  - "reduced the power demand associated with ML workloads during three grid events last year."
- **P39.** Google, 2026-03-19. https://blog.google/innovation-and-ai/infrastructure-and-cloud/global-network/demand-response-data-center-milestone/
  - "a key resource for new data centers to connect more rapidly to local grids."
- **P40.** arXiv 2507.00909, 2025-07-01. https://arxiv.org/html/2507.00909v1
  - "reduce power by 25% with respect to the average base load"
  - "all jobs completed within allowable SLA envelopes"
- **P41.** Utility Dive on the Duke study, 2025-02-11. https://www.utilitydive.com/news/us-grid-headroom-flexible-load-data-center-ai-ev-duke-report/739767/
  - "could accommodate 76 GW to 126 GW of new loads if they could be curtailed for 0.25% to 1% of their maximum uptime."
  - The about-98 GW at 0.5% figure comes from Duke's "nearly 100 GW" (Duke's site refused the fetch).

### Not found for section 3

- LevelTen P25 prices for 2026 by ISO and by European country (paywalled).
- Pexapark's index.
- Prices for the Talen-AWS, Duane Arnold, Kairos and Meta 2026 nuclear deals.
- Demand-response payments in Google's deals.
- The value of ERCOT's 4CP transmission charge.
- UK network and policy costs for large users in £/MWh.
- Sweden's 2026 full energy-tax rate.
- Germany's 2026 KWKG and offshore surcharges and their reductions for large users.

## 4. Colocation rents and power availability

Rents are USD per kW of IT capacity per month. Power is normally metered and passed through on top of rent, but I found no quotable source that states this.

### Table 4a. Wholesale colocation asking rents and vacancy

| Market | Period | Deal size | USD/kW-month | Vacancy | Source |
|---|---|---|---|---|---|
| North America, primary markets (average) | H2 2025 | 250-500 kW | 196.25 (+6.6% y/y). National average, all sizes: 194.95 | 1.4% (record low) | CBRE-NA-H225, CBRE-PR-FEB26 |
| North America, primary markets | H1 2026 | by tier | No dollar figures. Year on year: +4.3% (250-500 kW), +7.9% (0.5-3 MW), +8.3% (3-10 MW), +6.7% (10 MW and up). CBRE expects 250-500 kW to be above $215 | 1.4% | CBRE-NA-H126, CBRE-US-MID26 |
| North America (JLL) | H1 2026 | n/s | Rents up nearly 70% since 2020 | 1% (third year running) | JLL-NA-MID26 |
| Northern Virginia | Q1 2026 / H1 2026 | 250-500 kW / 10 MW and up | 190-235 / 160-185 | 0.24-0.3% | CBRE-GDC26, CBRE-NOVA-H126 |
| Chicago | Q1 2026 | 250-500 kW | 200-230 (+14.7% y/y) | 2.2% | CBRE-GDC26 |
| Dallas-Fort Worth / Atlanta | Q1 2026 | 250-500 kW | no dollar figure (flat / +2%) | 1.8% / 1% | CBRE-GDC26 |
| Phoenix | Q1 2025 | 250-500 kW | 190 | 1.7% | CBRE-GDC25 |
| Columbus | H1 2026 | n/a | not found | 0.1% | JLL-NA-MID26 |
| Europe, four major markets | Q1 2026 | 250-500 kW | 165-265 | 7.3% | CBRE-GDC26 |
| Frankfurt | Q1 2026 | 250-500 kW | 235-265 (up to €225 = $248.7, derived) | 5% | CBRE-GDC26, CBRE-EU-PR-JUN26 |
| London | Q1 2026 | 250-500 kW | maximum about £170 = $225 (derived) | 8.6% | CBRE-EU-PR-JUN26 |
| FLAP-D | Q3 2026 | n/a | n/a | 5.8% (all-time low) | CBRE-EU-Q326 |
| Amsterdam / Paris | Q1 2026 | n/a | not found | 9.4% / 6.7% | CBRE-GDC26 |
| Singapore | Q1 2026 | n/s | 330-475 (average 403) | 2% | CBRE-GDC26 |
| Johor | 2026 | n/a | not found | 0.7% | KF-NST |
| Tokyo | Q1 2026 | n/s | 280 average | 6% | CBRE-GDC26 |
| Hong Kong | Q1 2026 | n/s | 295 | 18% | CBRE-GDC26 |
| Sydney | Q1 2026 | n/s | 188 | 4.5% | CBRE-GDC26 |
| Mumbai | 2025 | over 5 MW | ₹6,000-7,500 = $69-86 (derived) | about 6% | AIM-CW-MUM (secondary) |
| São Paulo / Santiago / Querétaro | Q1 2026 | n/s | 130-190 / 190-210 / 250-270 | 9.6% / 3.3% / 10.6% | CBRE-GDC26 |
| Global weighted average | Q1 2025 | 250-500 kW | 217.30 | 6.6% | CBRE-GDC25 |

Preleasing:
- CBRE, H1 2026: 80.4% of the 7,481 MW under construction in North America is committed.
- CBRE, Northern Virginia: "All capacity delivering in 2026 has been committed."
- CBRE, Dallas-Fort Worth: 95% preleased.
- JLL, global: 77% of the pipeline is pre-committed.

### Table 4b. Power-availability constraints

| Place | Constraint | Wait, cap or size | Date | Source |
|---|---|---|---|---|
| Global primary markets | Grid-connection lead time | more than 4 years on average | Jan 2026 | JLL-PR-JAN26 |
| Global (107 markets) | Power delivery for new large loads | 4.4 years on average (about 5 in the Americas and EMEA, 2.7 in APAC) | May 2026 | CW-PR-MAY26, CW-SG-MAY26 |
| US (CBRE) | Power procurement | "10+ years in some markets". Existing projects' grid power "largely booked through 2030" | 2026 | CBRE-US-MID26, CBRE-NA-H225 |
| US generation queues (Berkeley Lab) | Request to commercial operation | median over 5 years for plants built in 2025 | May 2026 | LBNL-QU26 |
| ERCOT | Large-load interconnection requests | about 474 GW (about 90% data centres); about 205 GW eligible for "Batch Zero" | 2026-07-29 | ERCOT-SEN |
| Northern Virginia (Dominion) | Batch process | about 25 GW of delivery-point requests, dates through 2031 | 2026 | WTVR-DOM |
| Chicago (ComEd) | Power delivery | "into 2032 or later" | Q1 2026 | CBRE-GDC26 |
| Georgia Power | Pipeline against commitments | 76.2 GW pipeline against 12.4 GW committed | 2026-03-31 | GPC-Q126 |
| Arizona (APS) | Uncommitted queue | 19.0 GW, against a 2025 peak of 8.7 GW | 2026 | APS-DC |
| Ireland | CRU connection policy | New data centres must bring dispatchable generation or storage matching their import capacity; 80% renewable | 2025-12-12 | CRU-DEC25 |
| Netherlands / Amsterdam | National ban on hyperscale (10 ha and 70 MW) outside designated zones; Amsterdam halted new large sites | transformer lead times up to 3 years | 2025-2026 | DCK-NL |
| Frankfurt | Grid fully allocated | wait until the mid-2030s | 2026-03 | T3N-FRA, CBRE-GDC26 |
| West London | Substation and transmission | early 2030s; connection dates "as far as the late 2030s" | 2025-2026 | CBRE-GDC26, GLA-EV |
| Norway (Statnett) | Stop on new data-centre reservations | until 2027-08-01 at the latest. 0.8 GW connected, 4.2 GW reserved, 9.1 GW queued | 2026-11-09 | STATNETT |
| Sweden (Svenska kraftnät) | No decisions on new connections of 50 MW or more | until 2027-06-30 | 2026-12-03 | SVK |
| Singapore | Capacity allocated by call for applications (DC-CFA2) | 200 MW given to 4 operators | 2026-08-21 | EDB-RESULT |
| Malaysia / Johor | Load charge for new data centres | MYR 89.64/kW, up from 8.50. Whether it is monthly or one-time is unclear | 2026-12 | DT-MY |
| Greater Seoul | Size cap | 10 MW for new projects | 2026-05 | CBRE-APAC-PR |
| Hong Kong / Tokyo | Grid limits | 5-year power allocation lead times (Hong Kong) | Q1 2026 | CBRE-GDC26 |
| China (East Data West Computing) | n/a | not found | n/a | n/a |

The IEA expects "around 20% of planned data centre projects could be at risk of delays" (IEA-EAI). Currence puts 30-50% of large-scale capacity due in 2026 at risk (NW-CURRENCE).

### Is the binding constraint the price of power or getting power at all?

Getting power. Every analyst source found says so:
- CBRE: "Limited power availability remains the prime inhibitor".
- JLL: "Speed to power is the primary criteria driving site selection".
- Cushman & Wakefield: focus has shifted "to securing deliverable power".
- IEA: about 20% of projects are at risk of delay.

The cheapest power regions are the most rationed: Norway's stop, Sweden's pause, Québec's ministerial approval and doubled rate proposal, ERCOT's 474 GW queue, and Ireland's bring-your-own-generation rule. Price only matters among sites that can actually connect. No source measures price against availability directly; this is an inference from the sources above.

### Per-claim notes for section 4

All accessed 2026-12-11.

- **CBRE-GDC26.** CBRE Global Data Center Trends 2026, 2026-06-17 (Q1 2026 data). https://www.cbre.com/insights/reports/global-data-center-trends-2026
  - "ComEd power-delivery timelines remain extended into 2032 or later"
  - "Grid capacity in the Frankfurt data center central area remains constrained, with upgrades unlikely until the 2030s."
- **CBRE-GDC25.** CBRE Global Data Center Trends 2025, 2025-06-24. https://www.cbre.com/insights/reports/global-data-center-trends-2025
  - "Limited power availability remains the prime inhibitor of global data center growth in certain core hub markets"
- **CBRE-NA-H225.** CBRE North America Data Center Trends H2 2025, 2026-02-25. https://www.cbre.com/insights/books/north-america-data-center-trends-h2-2025
  - "Grid-power capacity for existing projects is largely booked through 2030 in most markets."
- **CBRE-PR-FEB26.** CBRE press release, 2026-02-26. https://www.cbre.com/press-releases/fast-growing-north-american-data-center-market-set-records-in-2025
  - "The national average lease rate rose by 6.5% year-over-year to $194.95 per kW/month"
- **CBRE-NA-H126.** CBRE North America H1 2026, 2026-08-27. https://www.cbre.com/insights/books/north-america-data-center-trends-h1-2026
  - "Power availability and infrastructure delivery timelines remain the most decisive factors"
- **CBRE-NOVA-H126.** https://www.cbre.com/insights/books/north-america-data-center-trends-h1-2026/northern-virginia-data-center-market
  - "Dominion Energy's batching system continues to extend power delivery timelines for new projects"
- **CBRE-DFW-H126.** https://www.cbre.com/insights/books/north-america-data-center-trends-h1-2026/dallas-ft-worth-data-center-market
  - "Behind-the-meter projects are gaining acceptance due to expanded grid-power timelines."
- **CBRE-SV-H126.** https://www.cbre.com/insights/books/north-america-data-center-trends-h1-2026/silicon-valley-data-center-market
  - "premium pricing for deployments offering near-term occupancy and available power"
- **CBRE-US-MID26.** https://www.cbre.com/insights/books/us-real-estate-market-outlook-midyear-review-2026/data-centers
  - "We expect average rental rates for 250-500kW requirements to be above $215 per kW per month."
- **CBRE-EU-PR-JUN26.** CBRE press release, 2026-06-22. https://www.cbre.com/press-releases/european-data-centre-supply-surges-as-growth-expands-beyond-core-markets-finds-cbre-research
  - "Frankfurt providers now charge up to €225 per kW/month"
- **CBRE-EU-Q326.** CBRE European Data Centres Figures Q3 2026, 2026-11-16. https://www.cbre.com/insights/figures/european-data-centres-figures-q3-2026
  - FLAP-D vacancy "an all-time low of 5.8% in Q3 2026"
- **CBRE-APAC-PR.** CBRE press release, 2026-05-21. https://www.cbre.com/press-releases/apac-data-centre-investment-hits-record-usd11-6-billion-as-power-access-reshapes-growth
  - "South Korea has restricted new projects within Greater Seoul to 10MW."
- **JLL-PR-JAN26.** JLL, 2026-01-06. https://www.jll.com/en-sea/newsroom/global-data-center-sector-to-nearly-double-to-200gw-amid-ai-infrastructure-boom
  - "average grid connection lead times exceeding four years in primary markets"
- **JLL-GDO26.** JLL, 2026-01-05. https://www.jll.com/en-us/insights/market-outlook/data-centers
  - "Energy infrastructure has emerged as the critical bottleneck constraining expansion."
- **JLL-NA-MID26.** JLL, 2026-08-11. https://www.jll.com/en-us/newsroom/data-center-demand-exceeds-expectations-in-h1-2026
  - "Columbus compressed to 0.1% vacancy"
- **CW-PR-MAY26.** Cushman & Wakefield, 2026-05-20. https://www.cushmanwakefield.com/id-id/news/2026/05/dallas-texas-ranked-number-one-primary-data-market-in-the-world
  - "average power delivery timelines for new large-load requests now stand at 4.4 years"
- **CW-SG-MAY26.** Cushman & Wakefield, 2026-05-21. https://www.cushmanwakefield.com/en/singapore/news/2026/05/global-data-centre-market-comparison-2026
- **ERCOT-SEN.** ERCOT Senate briefing, 2026-07-29. https://www.ercot.com/files/docs/2026/07/29/ERCOT-Senate-July-29-Panel-1-Assessing-The-Grid.pdf
  - "ERCOT is tracking approximately 474 GW of Large Loads seeking interconnection, of which ~90% are data centers."
- **WTVR-DOM.** WTVR, about 2026-10-27. https://www.wtvr.com/news/local-news/data-center-demand-dominion-oct-27-2026
  - "approximately 25,000 megawatts of large-load delivery point requests have been received"
- **GPC-Q126.** Georgia Power, Q1 2026 Large Load report (Georgia PSC filing). https://services.psc.ga.gov/api/v1/External/Public/Get/Document/DownloadFile/226607/107927
- **APS-DC.** APS. https://www.aps.com/datacenters
  - "an uncommitted queue of 19.0 GW"
- **LBNL-QU26.** Berkeley Lab, Queued Up 2026, May 2026. https://eta-publications.lbl.gov/publications/queued-2026-edition-characteristics
  - "the median duration from IR to COD was over 5 years for projects built in 2025." (Generation, not load.)
- **CRU-DEC25.** CRU, 2025-12-12. https://www.cru.ie/about-us/news/the-cru-publishes-its-decision-on-new-electricity-connection-policy-for-data-centres/
- **DCK-NL.** Data Center Knowledge, 2026-09-21. https://www.datacenterknowledge.com/data-center-site-selection/grid-constraints-steer-dutch-data-centers-beyond-amsterdam
  - "National policy also bars hyperscale projects – defined as at least 10 hectares and 70 MW – from most of the country."
- **T3N-FRA.** dpa via t3n, 2026-03-18. https://t3n.de/news/stromkapazitaet-erschoepft-frankfurt-erreicht-die-ausbaugrenze-fuer-rechenzentren-1734523/
  - "Neue Rechenzentren müssen auf Stromkapazitäten bis Mitte der 2030er warten." ("New data centres must wait for power capacity until the mid-2030s.")
- **GLA-EV.** London Assembly written evidence, September 2025. https://www.london.gov.uk/sites/default/files/2025-09/Written%20evidence%20for%20Planning%20and%20Regeneration%20Committee%20-%20Energy%20Infrastructure.pdf
- **STATNETT.** Statnett, 2026-11-09. https://www.statnett.no/om-statnett/nyheter-og-pressemeldinger/nyhetsarkiv-2026/midlertidige-tiltak-for-fortsatt-forsvarlig-systemdrift/
  - "800 MW datasenter er i dag tilknyttet nettet, 4 200 MW har fått reservert kapasitet, 9 100 MW står i kapasitetskø." ("800 MW of data centres are connected today, 4,200 MW have reserved capacity, 9,100 MW are in the capacity queue.")
- **SVK.** Svenska kraftnät, 2026-12-03. https://www.svk.se/press-och-nyheter/nyheter/allmanna-nyheter/2026/besked-om-nya-stora-elanslutningar-pausas-for-att-varna-elforsorjningen/
  - "fram till den 30 juni 2027" ("until 30 June 2027")
  - for loads of "50 MW eller mer" ("50 MW or more")
- **EDB-RESULT.** Singapore EDB, 2026-08-21. https://www.edb.gov.sg/en/news-and-insights/four-data-centre-proposals-selected-as-part-of-second-data-centre
  - "provisionally allocated 200 megawatts (MW) of new capacity to four data centre (DC) operators"
- **DT-MY.** Developing Telecoms (Bernama), 2026-12-04. https://developingtelecoms.com/telecom-technology/energy-sustainability/21234-new-data-centre-projects-in-malaysia-to-pay-ten-times-more-for-electricity.html
  - "a load charge of MYR89.64 (US$21.45) per kilowatt"
- **KF-NST.** New Straits Times citing Knight Frank, 2026-08-31. https://www.nst.com.my/amp/business/economy/2026/08/1522642/johor-data-centre-boom-hits-capacity-wall
  - "just 0.7 per cent of Johor's co-location data centre capacity vacant."
- **AIM-CW-MUM.** Analytics India Magazine citing Cushman & Wakefield, 2025-12-17. https://analyticsindiamag.com/ai-features/how-mumbai-keeps-winning-indias-data-centre-race/ (secondary)
- **IEA-EAI.** IEA, Energy and AI, executive summary, 2025. https://www.iea.org/reports/energy-and-ai/executive-summary
  - "around 20% of planned data centre projects could be at risk of delays"
- **NW-CURRENCE.** Network World, 2026-07-27. https://www.networkworld.com/article/4201941/up-to-50-of-data-center-capacity-slated-for-2026-could-be-delayed.html

Not found for section 4:
- Rents for Johor, Dublin, Amsterdam, Paris, Oslo and Stockholm.
- 2026 dollar rents for Dallas, Atlanta and Phoenix.
- Silicon Valley rents (unverified).
- A quotable statement that rents exclude power.
- PJM-wide and Oregon figures.
- China's East Data West Computing programme.
- Frankfurt's zoning-plan text.
- Uptime survey figures.

## 5. Three anchors for an all-in delivered price

"All-in delivered" means what a large (10 MW and up), steady GPU load pays per kWh at the meter: energy, network, capacity, and taxes other than VAT. Colocation rent and on-site losses (PUE) are excluded.

### Table 5. Anchors

| Anchor | USD/kWh | Range | Sourced basis | Caveats |
|---|---|---|---|---|
| **Cheap** (Québec, Nordic hydro, Texas, Gulf) | **0.050** | 0.035-0.065 | Several sources, listed below this table | Every cheap place is rationed or changing; see the notes below |
| **Typical** (US industrial average) | **0.090** | 0.080-0.125 | US industrial average 9.14¢, 2026 Jan-Sep (8.51¢ in 2025) [R-EIA-M, R-EIA-A]. Virginia, the largest data-centre market: industrial 10.05¢, commercial 11.24¢, 2026 YTD [R-EIA-M]. Japan extra-high voltage May-Jul 2026: $0.110-0.116 [R-EGC]. EU-27 band IG H1 2026, excluding VAT: $0.125 [R-ESTAT] | PJM capacity at the $325-333/MW-day caps adds about $13.5-13.9/MWh through 2028/29 [P1]. Ohio and Pennsylvania industrial prices rose 18-25% in 2026 YTD |
| **Expensive** (Germany, Ireland, UK, Singapore) | **0.200** | 0.15-0.30 | Several sources, listed below this table | Gas-linked markets swing with LNG: in Q2 2026, EU and Japanese spot prices were more than 30% higher year on year [R-IEA-MYU26] |
| *Stress case* (gas-linked markets, late 2026) | *0.35* | 0.32-0.40 | Germany's day-ahead averaged €237/MWh in November 2026 and €303 over Dec 1-10 [X1] = $0.26-0.33/kWh for energy alone (derived). Germany's 2025 network and non-VAT taxes add €0.056/kWh = $0.062 [P22] (derived total) | Only if Q4 2026 spot levels pass through into contract prices. Their cause and how long they last are not researched |

Sources for the cheap anchor:
- Hydro-Québec 50 MW Rate L: US 3.85¢ (April 2025) [R-HQ25].
- What Québec data centres pay on average: 6.82 Canadian ¢ = US 4.8¢ [R-BNN].
- Norway band IG, H1 2026: €0.0502 + the data-centre electricity tax = about $0.062 [R-ESTAT, P20].
- Texas industrial: 6.35¢ (2025), 6.79¢ (2026 YTD) [R-EIA-A, R-EIA-M].
- ERCOT solar PPA, P25: $49/MWh, energy only [P25].
- Saudi industrial: 20 halalas = $0.053 (23 halalas = $0.061 from 2027) [R-SA].
- Iceland: $0.031 plus transmission [R-LV].

Caveats on the cheap anchor:
- **Québec.** Loads of 5 MW or more need ministerial approval. The proposed data-centre rate of 13 Canadian ¢ would put Québec at about US 9¢ [R-HQ-DC, R-BLG].
- **Nordics.** Norway has stopped new data-centre reservations until August 2027. Sweden has paused decisions on 50 MW or more until June 2027. Sweden's data-centre tax brings its price to about $0.11 [P17]. Cheap Nordic energy is a northern-zone fact: SE1 and SE2 averaged €16.5-16.7/MWh in 2025. Southern NO2 averaged €65.40 in 2025 and €232/MWh in December 2026 [N1, X1]. These are Nord Pool's averages, and SMARD's for NO2.
- **Texas.** ERCOT has a 474 GW large-load queue.
- **Gulf.** Advanced GPUs need a US export licence (country group unverified), and there is 2026 war and LNG risk.

Sources for the expensive anchor:
- Germany: band IG H1 2026 excluding recoverable taxes, $0.140. 2025 components including the electricity tax data centres pay, $0.165 [R-ESTAT, P22, P15].
- Ireland: band IG, $0.18-0.20 [R-ESTAT].
- Singapore: the wholesale price alone was $0.171 over Jan-Sep 2026 and $0.32 in September 2026, before network charges (low-tension network charge 6.10 S¢ = $0.047) [R-SG-USEP, R-SG-TARIFF].
- Malaysia's ultra-high-voltage class: about $0.14-0.147, an analyst estimate [R-MY].
- UK extra-large users: $0.282 in 2025, $0.294 in Q2 2026 [R-DESNZ].

### What the gap is worth (derived; 1 kW of continuous load = 8,760 kWh a year)

| | Cheap | Typical | Expensive |
|---|---|---|---|
| Power cost per kW of continuous load per year | $438 | $788 | $1,752 |
| Saving if moved to "cheap", per kW-year | n/a | $350 | $1,314 |
| Saving per MW of continuous load per year | n/a | $0.35M | $1.31M |
| The same per kW of IT capacity at PUE 1.3 (× 1.3) | $569 | $1,025 | $2,278 |

- **Extremes.** Montréal at 50 MW (US 3.85¢) against UK extra-large (29.4¢) is a gap of about $0.255/kWh, 7.6×. That is $2,234 per kW-year.
- **Against rent.** Wholesale colocation rent is about $195-235 per kW-month in North America and about $403 in Singapore [CBRE], i.e. $2,340-2,820 and about $4,840 per kW-year, excluding power. Rent is the same order as the power bill, or larger. So a site's rent, and whether it has capacity at all, can outweigh its power price.
- **Hourly prices** (section 2) do not change these anchors for a flat 24/7 load. They matter only for load that can be shifted or curtailed. Cutting the dearest 1% of hours in 2025 saved $0.002-0.003/kWh in Germany and at ERCOT, and about $0.014 in South Australia (derived) [X1, E4, A1]. That is small next to the $0.04-0.15/kWh gap between regions.

## 6. Per-claim notes: retail prices, sanctions, context

All accessed 2026-12-11. Tables were downloaded and parsed locally where noted.

### United States

- **R-EIA-A.** EIA, Electric Power Annual, Table 2.10, "Average Price of Electricity to Ultimate Customers by End-Use Sector, by State, 2025 and 2024 (Cents per Kilowatthour)". Released 2026-10-21; values final. https://www.eia.gov/electricity/annual/table.php?t=epa_02_10
  - US industrial 8.51 (2025) and 8.13 (2024). Commercial 13.37 and 12.75.
- **R-EIA-M.** EIA, Electric Power Monthly, Table 5.6.B, "...by State, Year-to-Date through September 2026 and 2025". Released 2026-11-24; 2026 values preliminary. https://www.eia.gov/electricity/monthly/epm_table_grapher.php?t=epmt_5_6_b
  - US industrial 9.14 (2026 YTD) against 8.54 (2025 YTD).
- **R-EIA-T28.** EIA, Electric Power Annual, Table 2.8, note. https://www.eia.gov/electricity/annual/html/epa_02_08.html
  - "Starting in 2023- Many of the changes in the industrial and commercial sector retail sales are the result of improved reporting practices for data center and cryptocurrency mining operations."
- **R-EIA-TIE.** EIA, Today in Energy, 2026-05-05. https://www.eia.gov/todayinenergy/detail.php?id=67664
  - "The growth in sales of electricity in Virginia is largely driven by a concentration of data centers"
  - "Commercial electricity sales in Virginia increased by nearly 30.0 million megawatthours (MWh) between 2019 and 2025"

### Europe and UK

- **R-ESTAT.** Eurostat nrg_pc_205, "Electricity prices for non-household consumers - bi-annual data". Dataset updated 2026-10-19.
  - Query: https://ec.europa.eu/eurostat/api/dissemination/statistics/1.0/data/nrg_pc_205?format=JSON&lang=EN&nrg_cons=MWH_GE150000&tax=X_VAT&currency=EUR&unit=KWH&sinceTimePeriod=2023-S1. I also pulled MWH70000-149999, MWH20000-69999, X_TAX and I_TAX.
  - Band codes: MWH_GE150000 = band IG. Tax codes: X_VAT = "Excluding VAT and other recoverable taxes and levies"; X_TAX = excluding all taxes.
  - Germany H1 2026 is flagged provisional.
  - Finland and Czechia band IG are confidential. The Baltic states show 0.0000 in band IG, which I treat as no data.
  - Band IG H1 2026, EUR/kWh: excluding VAT (X_VAT), DE 0.1267, IE 0.1654, NL 0.1058, ES 0.0777, FR 0.0722, SE 0.0881, NO 0.0502, EU 0.1128. All taxes included (I_TAX): DE 0.1630, IE 0.1803, SE 0.1101.
- **R-DESNZ.** UK DESNZ, "Gas and electricity prices in the non-domestic sector" (Quarterly Energy Prices tables 3.4.1 and 3.4.2). Page updated 2026-09-29.
  - File: https://assets.publishing.service.gov.uk/media/6ab543da997a4b2950cceedc/table_341.xlsx
  - Notes sheet: "Prices shown are fully delivered prices, including all elements except VAT and, for Table 3.4.1, Climate Change Levy."
  - Band definition: "Extra Large | >150,000" MWh.
  - Extra Large, including the levy: 22.15p (2024), 21.38p (2025), 21.42p (Q1 2026), 22.25p (Q2 2026, provisional). Excluding the levy: 20.93p (2025), 21.78p (Q2 2026).
  - Very Large (70-150 GWh): 22.09p (2025).

### Canada and Iceland

- **R-HQ25.** Hydro-Québec, "Comparison of Electricity Prices in Major North American Cities", rates in effect 2025-04-01. https://www.hydroquebec.com/data/documents-donnees/pdf/comparaison-prix-2025-en.pdf
  - Downloaded and parsed. A 2026 edition was not found at the matching URL (404).
  - 5 MW profile: "For a monthly consumption of 3,060,000 kWh and a power demand of 5,000 kW"
  - 50 MW profile: "Supply voltage of 120 kV, customer-owned transformer."
  - Exchange rate: "(C$1 = US$0.6970), the rate in effect at noon on April 1, 2025"
  - Ranking: "For industrial customers with a power demand of 50,000 kW and a load factor of 85%, Montréal is in second place, coming in just behind Winnipeg."
- **R-HQ-DC.** Hydro-Québec news release, 2026-02-19. https://news.hydroquebec.com/news/press-releases/all-quebec/hydro-quebec-proposing-regie-energie-new-rate-large-data-centres-adjustment-rate-cryptographic-use-applied-blockchains.html
  - "which is equivalent to an average of 13¢/kWh, approximately double what current large-power customers pay."
  - "The rate is expected to take effect in the second half of 2026, subject to approval by the Régie de l'énergie."
- **R-BNN.** BNN Bloomberg (Canadian Press), 2026-10-01. https://www.bnnbloomberg.ca/business/technology/2026/10/01/hydro-quebec-to-face-off-against-industry-actors-like-google-in-data-centre-hearing/
  - "Data centres currently pay an average of 6.82 cents per kWh, according to Hydro-Québec's calculations."
  - "The first part of the hearing is scheduled to last until Oct. 9, with a second part planned in December."
- **R-BLG.** BLG, 2026-07-08. https://www.blg.com/en/insights/2026/07/data-centre-regulation-in-quebec-from-honeyed-promise-to-iron-control
  - "In 2023, Québec introduced a requirement for ministerial authorization for projects consuming 5 megawatts (MW) or more."
  - The same article dates the supplier-application step to 2025.
- **R-LV.** Landsvirkjun, Financial Statements 2025, signed Reykjavík 19 February 2026. https://ml-eu.globenewswire.com/Resource/Download/5edca2ba-2338-441e-af1a-7aada3d8a086
  - Key-metrics row, 2025 to 2021: "Av. price for ind. users excl trm. USD/MWh* .... 31.1 29.9 30.6 42.9 32.7"
  - "* Average prices exclude transmission cost"
  - "Sales to data centres declined slightly compared with the previous year, as those customers reconfigure their operations, increasing emphasis on artificial intelligence."
  - Landsnet's transmission tariff for large users: not found.

### Asia

- **R-EGC.** Japan Electricity and Gas Market Surveillance Commission, 電力取引の状況 (令和8年7月分, i.e. July 2026). Published 2026-10-15, revised 2026-10-29. Index: https://www.egc.meti.go.jp/info/business/report/results.html
  - Data files: https://www.egc.meti.go.jp/info/public/excel/20261029001b.xlsx (July 2026), .../20260915001b.xlsx (June), .../20260817001b.xlsx (May).
  - My calculation: national extra-high-voltage (特別高圧) sales revenue for all retailers (販売額, 千円) ÷ volume (販売電力量, MWh). For July 2026, ¥379.80bn ÷ 20,612,689 MWh = ¥18.43/kWh.
  - Note 2 in the file warns that monthly figures follow meter-reading cycles: "実際のN月需要に対する実績とは一致しない" ("does not match actual demand in month N").
  - Unknown: whether 販売額 includes consumption tax or the renewable-energy surcharge.
  - 2025 monthly files were blocked after three downloads (HTTP 202 challenge). So the 2025 average is **not found**.
- **R-SG-USEP.** EMA, "Average Monthly Uniform Singapore Energy Price (USEP), 2005 - 2026", as of September 2026, "Source: Energy Market Company (EMC)". https://www.ema.gov.sg/content/dam/corporate/resources/statistics/files/pdf/Average%20Monthly%20USEP%20(as%20of%20Sep%2026).pdf.coredownload.pdf
  - 2025 months (S$/MWh): 101.5, 108.9, 107.2, 115.7, 166.4, 130.9, 121.6, 103.6, 106.5, 102.0, 139.7, 95.1. Mean 116.6 (derived).
  - 2026 months: 118.6, 132.9, 160.4, 194.5, 181.1, 205.6, 245.2, 332.5, 411.7. Jan-Sep mean 220.3 (derived).
  - 2024 mean: 163.2 (derived).
- **R-SG-TARIFF.** SP Group tariff page. https://www.spgroup.com.sg/our-services/utilities/tariff-information
  - 1 October to 31 December 2026: 28.59 ¢/kWh before GST (31.16 with GST).
  - Components: energy 22.18, network 6.10, MSS 0.23, market admin and PSO 0.08.
  - Rates for high-tension or contestable users are not on the page.
- **R-MY.** Malaysia.
  - EdgeProp, 2025-07-02, citing analysts: "average tariffs of about 60 sen per kilowatt-hour"; "may see their electricity bills rise by up to 15%". https://www.edgeprop.my/content/1912986/data-centres-malaysia-pay-10%E2%80%9315-more-electricity-analysts-say
  - The Star (StarBiz 7) via TNB news clip, 2026-11-14: "Based on analyst estimates, DCs could pay an effective average rate of around 60 sen per kWh under the UHV tariff". https://www.tnb.com.my/assets/newsclip/14112026a.pdf
  - The base tariff was 45.40 sen/kWh from 2025-07-01 (same clip).
  - The official ultra-high-voltage schedule was not retrievable: TNB's tariff pages render by script.
- **R-CN.** China, weak. A Financial Times report from November 2025, carried by many outlets. I could not retrieve an article body (The Standard 403; Tom's Hardware body not rendered). Quoted from the search-result text:
  - "Industrial electricity prices in these western provinces are already approximately 30% lower than those in coastal China"
  - Subsidies cut them "to around RMB 0.4, or 5.6 US cents, per kilowatt-hour"
  - Provinces named: Gansu, Guizhou, Inner Mongolia. Discount: "up to 50%".
  - Eligibility: domestic-chip data centres only.
- **R-ASPI.** ASPI Strategist, 2026-05-06. https://www.aspistrategist.org.au/abundant-electricity-isnt-enough-chinas-overbuilt-ai-computing-power-is-underused/
  - Data centres using domestic chips receive "electricity subsidies of up to 50 percent".
  - Some western data centres have "utilisation rates as low as 20 to 30 percent".
- **R-IN.** India, weak and unverified (search-result text only):
  - Maharashtra industrial tariff "Rs 8.32 per unit" (a political statement).
  - Tamil Nadu high-tension industrial ₹7.50/kWh plus ₹608/kVA-month, from a vendor blog: https://bharatdcim.pages.dev/blog/tamil-nadu-dc-power-tariff-2026
  - The CEA tariff compendium was not retrievable (404).

### Middle East

- **R-SA.** Saudi Arabia, reported. The SEC page body renders by script, and Saudi Gazette returned 402, so these are the search engine's snippets of those pages:
  - SEC consumption tariffs (https://www.se.com.sa/en/Ourservices/ColumnC/Bills-and-Consumption/ConsumptionTariffs): "An additional charge of 2 halalas per kilowatt-hour (kWh) is added to the electricity tariff for non-eligible establishments in the industrial, commercial, and agricultural sectors", "starting from 28-05-2025".
  - Saudi Gazette (https://saudigazette.com.sa/article/665754/saudi-arabia/saudi-arabia-announces-revised-electricity-water-and-wastewater-tariffs-effective-january-1-2027): "For the industrial sector connected to the electricity transmission or distribution network, the tariff will be 23 halalas per kWh." Effective 2027-01-01.
  - The 18-halala base rate for 2018-2025 is from the same snippets and Argaam (https://www.argaam.com/en/article/articledetail/id/1954484, body not retrieved).

### Global small-business benchmark

- **R-GPP.** GlobalPetrolPrices.com country pages, e.g. https://www.globalpetrolprices.com/Japan/electricity_prices/
  - "These retail prices were collected in March 2026."
  - Prices "include the cost of power, distribution and transmission, and all taxes and fees".
  - The summary page, https://www.globalpetrolprices.com/electricity_prices/, defines business prices at 1,000,000 kWh a year (2023-2026 averages).
  - Secondary source; small-business, not large-load.

### IEA context

- **R-IEA-E26.** IEA, Electricity 2026, prices chapter (wholesale data updated 2026-01-26). https://www.iea.org/reports/electricity-2026/prices
  - EU prices for energy-intensive industry in 2025 were "again averaging over twice US levels and nearly 50% above those in China"
  - "The average EU wholesale price in 2025 was up around 10% y-o-y to about USD 95/MWh"
  - Negative prices in France, Germany, the Netherlands and Spain: "the proportion of hours with negative prices reaching 6% in 2025"
- **R-IEA-CHART.** IEA chart, "Estimated final electricity price for large industrial customers in energy-intensive industries, 2019-2025", last updated 2026-03-04. Data not downloadable. It notes that US figures are based on Texas industrial prices. https://www.iea.org/data-and-statistics/charts/estimated-final-electricity-price-for-large-industrial-customers-in-energy-intensive-industries-2019-2025
- **R-IEA-MYU26.** IEA, Electricity Mid-Year Update 2026, executive summary. https://www.iea.org/reports/electricity-mid-year-update-2026/executive-summary
  - "the temporary loss of nearly 20% of global LNG supply has triggered significant price volatility"
  - Q2 2026: "average spot wholesale electricity prices in the European Union and Japan increased by more than 30% year‑over‑year"
  - US: "largely unchanged"
  - Australia: "about 45% lower"

### Sanctions and export controls

- **S-IR.** 31 CFR 560.204 (CFR 2025 edition, govinfo). https://www.govinfo.gov/link/cfr/31/560?year=2025&link-type=pdf&sectionnum=204
  - "...or by a United States person, wherever located, of any goods, technology, or services to Iran or the Government of Iran is prohibited"
- **S-RU.** 15 CFR 746.8 (1-1-26 edition, govinfo). https://www.govinfo.gov/link/cfr/15/746?year=2026&link-type=pdf&sectionnum=8
  - "§ 746.8 Sanctions against Russia and Belarus. (a) License requirements."
- **S-AC.** 15 CFR 742.6(a)(6) (2026 edition, govinfo). https://www.govinfo.gov/content/pkg/CFR-2026-title15-vol2/pdf/CFR-2026-title15-vol2-sec742-6.pdf
  - "(B) Country Groups D:1, D:4, or D:5 license requirement excluding destination also specified in Country Groups A:5 or A:6."
  - Paragraph (A) covers exports "to or within either Macau or a destination specified in Country Group D:5".
- **S-FR2023.** BIS interim final rule, 88 FR 73458, 2023-10-25. https://www.govinfo.gov/content/pkg/FR-2023-10-25/pdf/2023-23055.pdf
  - The rule "broadens the country scope for these controls ... to destinations specified in Country Groups D:1, D:4, and D:5 ... that are not also specified in Country Groups A:5 or A:6"
  - **Not verified:** the country-group membership table (Supplement No. 1 to part 740) could not be retrieved (eCFR overloaded; BIS link redirected). So which Gulf states and Central Asian countries fall in D:1 or D:4 is unconfirmed.
  - Not covered here: 2025-26 licence decisions for specific chips (e.g. Nvidia H20 and H200 to China; Gulf licences).

## 7. Biggest unknowns and conflicts

1. **What hyperscalers actually pay.** Their contracts (PPAs, special contracts, nuclear deals) are almost never disclosed. Analyst estimates for the nuclear deals run from $70 to $115/MWh. The anchors use public tariffs and averages, which may overstate prices for the largest buyers in cheap regions and understate the premium for firm 24/7 clean power.
2. **Where cheap power is changing:**
   - Québec's data-centre rate (13 Canadian ¢) is before the Régie, with hearings in October and December 2026.
   - Sweden's 2026 energy-tax rate is unresolved.
   - Germany's grid subsidy shrinks in 2027 (transmission charge 3.54 ct/kWh even with the subsidy).
   - Malaysia's ultra-high-voltage rate is known only from analysts.
   - Saudi industrial rises to 23 halalas in 2027.
3. **Missing primary large-user data:**
   - South Korea, India, UAE, Brazil, Chile, Paraguay, Ethiopia and Kazakhstan rest on a small-business secondary series (GlobalPetrolPrices) or weak reports.
   - China's east-west data-centre prices rest on press reports of one FT story.
   - Japan's 2025 average was not retrieved.
4. **Unit and definition mismatches:**
   - The EIA sector split misclassifies data centres (many are "commercial").
   - Eurostat's two series treat recoverable taxes differently (Germany €0.1323 against €0.1457 for 2025).
   - Nordic band averages exclude the full electricity tax data centres pay.
5. **2026 is a shock year for gas-linked markets** (Middle East conflict, Qatar LNG force majeure).
   - Singapore, Japan and EU prices for 2026 may not represent later years.
   - The Q4 2026 jump (Germany €237-303/MWh, JEPX ¥28.9/kWh in November) is unexplained here. The delivered-price data in Tables 1b and 1c (Eurostat H1 2026, DESNZ Q2 2026, Japan July 2026) predates it.
6. **Wholesale gaps.** India IEX annual averages and PJM daily spreads were not found. Hourly statistics for Spain, SE1-SE3 and Finland are left out: the only interval data at hand carried a licence for internal use.
7. **Hourly-capture figures** (section 2) are energy-only and derived. No published study of flexible data-centre savings was found.
6. **Export-control country groups** (Gulf, Kazakhstan) and current licence practice were not verified in this pass.
