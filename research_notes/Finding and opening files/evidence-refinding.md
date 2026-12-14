# Evidence for question 1: finding files by context and provenance

Quotes and numbers checked against each paper's PDF on 2026-12-07. Page numbers are as given in each factury note (`factury/research/papers/<note>.md`), which also says whether they are the printed or the PDF's own pages. Abstract-only items at the end were not checked against a PDF and are not filed.

## Stuff I've Seen (Dumais et al., SIGIR 2003) — note stuff-ive-seen-2003.md

Links: https://doi.org/10.1145/860435.860451 ; read: https://www.cs.odu.edu/~sampath/courses/w17/cs599/papers/SISCore-SIGIR2003-Final.pdf (PDF pages; p. 1 = proceedings p. 72)

- Deployment: "We report qualitative and quantitative data from 234 people who used SIS during a six week period from August 1st, 2002 through September 16th, 2002." (p. 3)
- Queries: "SIS users executed more than 8200 queries. They issued an average of 4.4 queries per day" ... "Users took advantage of the system on 84% of the work days they had it installed." (p. 4)
- "Only 7.5% of the queries involved explicit Boolean operators (AND, OR, NOT, +, -), phrases, or field restrictions" ... "Queries were short, averaging 1.59 words." (p. 4)
- "Forty eight percent of the queries involved a filter" ... "The next most common filter was to restrict to a specified date range." "Fifty percent of the query refinements involved filters, 35% involved changes to the query string" (p. 4)
- "25% of the queries involved people's names suggesting that people are a powerful memory cue for personal content." (p. 5)
- "Email was by far the most common type opened (76%), followed by web pages (14%) and files (10%)." (p. 5)
- "Overall, 6.6% of the items opened were first seen that day, 21.9% within the last week, 45.9% within the last month, and 89.4% during the last year." ... "items up to eight years old being opened." (p. 5)
- "The fitted function is log(Frequency) = -0.68*log(DaysSinceItemModified) + 2.02." (r² = .62) (p. 5)
- Table 3: of 8,254 queries, sorted by Date 5,037, Rank 2,038, Title 436, Author 423, Path 166 (p. 6). "Regardless of which sort order people started with, they issued more queries in which they sorted the results by Date" ... "Date is a more useful attribute than Rank for finding personal items." (p. 6)
- "Rank is determined by an Okapi-based algorithm, and Date is the last time an item was modified." (p. 5)
- Table 4: "The previews of items that SIS provides are useful" 4.06 of 5; "SIS-like search service should be an essential functionality in any computer" 4.55 (p. 7)
- "SIS was often quite useful when they could only remember one or two vague things about an item, e.g, a general time frame or a rough topic." (p. 7)
- "Date and people names, in particular, provide rich contextual cues for retrieval, while standard ranking functions seem less important in the context of personal information." (p. 7)

## Connections (Soules and Ganger, SOSP 2005) — note connections-2005.md

Links: https://doi.org/10.1145/1095810.1095822 ; read: https://www.pdl.cmu.edu/ftp/ABN/soules-sosp05.pdf (PDF pages)

- "By tracing file system calls, Connections can identify temporal relationships between files and use them to expand and reorder traditional content search results." (p. 1)
- "Connections improves the average recall (from 13% to 22%) and precision (from 23% to 29%) on the first ten results. When averaged across all recall levels, Connections improves precision from 17% to 28%." (p. 1)
- "modest increases in average query time (2 seconds), indexing time (23 seconds daily), and index size (under 1% of the user's data set)." (p. 1)
- Method: "we traced the desktop computers of six computer science researchers for a period of six months" ... "a 30 second relation window, a directed edge style, and a read/write operation filter" ... "Each user submitted 3-5 queries." ... "a path length of 3 and a weight cutoff of 0.1%, and used the Basic-BFS ranking algorithm with an α parameter of 0.75." (p. 6)
- Table 3 (25 queries): recall at cutoff 10, 20, 30, 50, 100, inf.: Indri 13/16/18/25/28/34, Connections 22/29/34/40/45/74; precision Indri 23/20/17/17/17/15, Connections 29/25/23/21/20/16 (p. 7)
- "Glimpse has a 20% recall and 29% precision, while Glimpse-Connections has a 62% recall and 48% precision." (p. 8)
- Directories as context: "Indri-Dir significantly underperforms both Connections and Indri on all metrics." ... "users often organize files in one way and then use them in another." (p. 9)
- Container files: "Such 'meta-files' are composed of several smaller sub-units of data. Because the trace data cannot distinguish among relationships for individual sub-units, these files often have misleading edges" (p. 8)
- Web graph ranking: "a file with many outgoing and incoming links in the result-graph (such as '.bash history') is neither an authority nor a hub in terms of accuracy of links, however shows up as both within HITS." (p. 11)
- "Using almost any set of 'reasonable' parameters, Connections outperforms content-only search." (p. 12)
- "The average indexing time per day was 23 seconds with a standard deviation of 38 seconds. The longest indexing time observed was 702 seconds." ... "none requiring more than 150 MB. On average, the index size was less than 1% of the size of the user's data set." ... "average query time across all queries is 2.62 seconds, a combination of the content search (0.98 seconds) and context search (1.64 seconds)" (p. 12)
- "Connections also uses the filename as a tag to the file's relation information, which can be faulty (e.g., if a user renames a file, or has multiple paths to the same file)." (p. 13)
- "should deleted files eventually be pruned from the relation-graph?" (p. 13)

## Using Provenance to Aid in Personal File Search (Shah, Soules, Ganger and Noble, USENIX ATC 2007) — note provenance-file-search-2007.md

Links: https://www.usenix.org/legacy/events/usenix07/tech/full_papers/shah/shah_html/index.html ; read: https://www.pdl.cmu.edu/ftp/ABN/usenix07.pdf (PDF pages 1 to 14)

- "Search results generated by our causality mechanism are rated a statistically-significant 17% higher on average over all queries than by using content-only search or context-enhanced search with temporal locality." (p. 1)
- "Temporal locality is likely to capture many true relationships, but may also capture spurious, coincidental ones. For example, a user who listens to music while authoring a document in her word processor may or may not consider the two 'related'" (p. 1)
- Causality: "(a) Any previous files read within the same process are tied to the current file being written; (b) Further, the algorithm tracks IPC transmits and its corresponding receives" ... "Causality forms fewer relationships than temporal locality, avoiding many false relationships." (p. 3)
- Deleted files: "If a file is deleted, its node in the relation graph becomes a zombie: it relinquishes its name but maintains its current weight. The basic BFS algorithm uses a zombie's weight in its calculations, but a zombie can never be returned in the search result list." (p. 5)
- Study: "Our study ran during June and July 2006, starting with 75 participants" ... "Of the initial 75 participants, 27 (36%) ... completed the full study." (p. 8)
- Rating task: "The temporal locality algorithm is statistically indistinguishable from content-only search (t99 = −0.880, p=0.3812), while the causality algorithm is rated, on average, about 17% better (t99 = 2.93, p=0.0042). Random-ranking is rated about 36% worse on average" (p. 10)
- Latency: "Half of all queries are answered within 0.8 seconds, three-quarters within 2.8 seconds, but there is a heavy tail. The context-enhancing phase takes about 67% of the entire search process on average." (p. 12)
- Fallback behaviour: "participants used our search tool as an auxiliary method of finding content: they first look through their directory hierarchy for a particular file, switching to keyword search after a few moments of failed hunting." (p. 13)
- "Our population issued 182 queries" ... "Most queries, 91%, were fresh, having never been issued before. About 9% of search terms were for filenames. Since Windows XP lacks a rapid search-by-filename tool similar to UNIX's slocate" ... "half of all files selected were accessed within the past 2 days." (p. 13)

## The Perfect Search Engine Is Not Enough (Teevan, Alvarado, Ackerman and Karger, CHI 2004) — note orienteering-2004.md

Links: https://doi.org/10.1145/985692.985745 ; read: https://people.csail.mit.edu/teevan/work/publications/papers/chi04.pdf (printed pages 415 to 422)

- "our participants navigated to their target with small, local steps using their contextual knowledge as a guide, even when they knew exactly what they were looking for in advance." (p. 415)
- "our participants used keyword search in only 39% of their searches, despite almost always knowing their information need up front." (p. 415)
- Method: "15 participants reported their most recent search activity. We interviewed each participant twice daily on five consecutive days" ... "Our participants consisted of 15 graduate students (10 men, 5 women) in Computer Science at MIT." (p. 416)
- "only 34 of the 81 searches for specific information that we observed (42%) involved keyword search, compared to 23 of the 42 searches for general information (55%)." (p. 417)
- "participants often remembered a lot about the source." (p. 417)
- "orienteering might sometimes be used because it is easier to recall the intermediate steps than to explicitly name the target." (p. 419)
- "it allowed participants to arrive at their result along a path they could understand. This process enabled them to understand exactly how the search was performed, and consequently to accept negative results." (p. 419)
- "Search tools could enable a similar understanding by showing the context of any results provided (e.g., the source ...)" ... "a next generation search tool could return one or more paths to the potential targets it finds, thus helping the user navigate incrementally." (p. 421)

## The use of attention resources in navigation versus search (Bergman, Tene-Rubinstein and Shalom, Personal and Ubiquitous Computing 2013) — note navigation-vs-search-attention-2013.md

Links: https://doi.org/10.1007/s00779-012-0544-z ; read: https://is.biu.ac.il/files/is/The%20use%20of%20attention%20resources%20in%20navigation%20versus%20search.pdf (PDF pages; p. 1 = journal p. 583)

- "Even when using highly advanced search engines, people tend to use navigation for the majority of their file retrievals and use search only as a last resort in those cases where they do not remember the location of their files [5]." (p. 1; [5] is Bergman et al., ACM TOIS 2008)
- "Search took nearly three times longer than navigation, was more vulnerable to mistakes and retrieval failures and was perceived as more difficult on a subjective evaluation." (p. 1)
- "Participants were 62 users of Windows 7, half of them (31) women." (p. 4)
- Table 1: retrieval time navigation M = 17.75 s (SD 17.51), search M = 50.11 s (SD 62.83); mistakes 0.56 vs 1.28; failures N = 1 (1.6 %) vs N = 7 (11 %); subjective difficulty 1.64 vs 2.4 (p. 5)
- "The average navigation time for these 27 pairs (M = 10.45 s, SD = 4.98 s) was not significantly different and very similar to their average search time (M = 12.13 s, SD = 5.81 s)." ... "words recalled after navigation (M = 6.48, SD = 1.85) was larger than the number of words recalled after search (M = 5.74, SD = 1.68), t(26) = 2.39, p < 0.05" (p. 5)
- Handicap: "we prevented the participants from searching by using the file name (as it was given them by the tester)." ... "the average answer was 3.65 (SD = 1)" (p. 5)

## Provenance-Aware Storage Systems (Muniswamy-Reddy, Holland, Braun and Seltzer, USENIX ATC 2006) — note pass-2006.md

Link and read: https://www.usenix.org/legacy/event/usenix06/tech/full_papers/muniswamy-reddy/muniswamy-reddy.pdf (printed pages 43 to 56)

- "A Provenance-Aware Storage System (PASS) is a storage system that automatically collects and maintains provenance or lineage, the complete history or ancestry of an item." (p. 43)
- "Separating provenance from its data introduces problems such as: ensuring consistency between the provenance and the data, enforcing provenance maintenance, and preserving provenance during backup, restoration, copies, etc." (p. 43)
- "Provenance requires access controls different from the data it describes. Consider an employee performance review that includes input from others: while the review itself must be readable by the employee, the provenance must not" ... "the security model for provenance can be divided into two pieces: one that protects access to ancestors and descendants and one that protects access to attributes." (p. 47)
- Versions: "The system would truncate b and write new data to it, logically creating a new version of b. The system needs to ensure that there is a new version for the provenance of b, as the new b may have no relationship whatsoever to the old." (p. 50)
- "This build generates 399 MB of data producing 11% space overhead and 10.5% execution time overhead (increasing from 2227 seconds to 2461 seconds)." (p. 54)
- "even though a makefile query performs nearly 500 lookups per file, it does so in only 65 ms due to the index capabilities of Berkeley DB." (p. 54)

## Semantic File Systems (Gifford, Jouvelot, Sheldon and O'Toole, SOSP 1991) — note semantic-file-systems-1991.md

Links: https://doi.org/10.1145/121132.121138 ; read: https://web.mit.edu/6.826/www/notes/HO13.pdf (handout pages)

- "A semantic file system is an information storage system that provides flexible associative access to the system's contents by automatically extracting attributes from files with file type specific transducers." (p. 2)
- Example: `% cd /sfs/exports:/lookup_fault` then `% cd ext:/c` (p. 3)
- "A semantic file system is query consistent when it guarantees query results that correspond to its current contents. If updates cease to the contents of a semantic file system it will eventually be query consistent. This property is known as convergent consistency." (p. 5)
- "The Index Master module examines the modification log generated by the file server process every two minutes." (p. 7)
- "At present, we only index publicly readable files. We are investigating indexing protected files as well, and limiting query results to entities that can be read by the requester." (p. 7)
- "Our present implementation deals with deletions by keeping a table of deleted entities and removing them from the results of query processing." ... "We are investigating performing file and directory renames without reindexing the underlying files." (p. 7)
- "full indexing of our user file system processed 68 MBytes in 7,771 files (Table 1). Indexing the resulting 1 million attributes took 1 hour and 36 minutes (Table 2). This works out to an indexing rate of 712 KBytes/minute." Index total 10,019 KBytes (Table 2). (p. 8)
- "In update tests simulating typical user editing and compiling, incremental indexing is normally completed in less than 5 minutes." (p. 8)
- "lookup operations are delayed by 2 ms on average" ... first `ls` of a virtual directory about 2 seconds; "an average response time of 5.4 seconds when the result set grew to 545 entities." (p. 9)

## Lifestreams (Freeman and Gelernter, SIGMOD Record 1996) — note lifestreams-1996.md

Links: https://doi.org/10.1145/381854.381893 ; read: https://sigmodrecord.org/publications/sigmodRecord/9603/pdfs/381854.381893.pdf (journal pages 80 to 86; scanned, OCR)

- "'Naming' a file as it is created and choosing a location for it is unneeded overhead. Names should be required only when users feel like inventing them" ... "many filenames are not only pointless but useless for retrieval purposes. Storage locations are effective only as long as the user remembers them." (p. 80)
- "Substreams are dynamic. If you allow one to persist, it will collect new documents that match your search criteria as they arrive from the outside or as you create them." (p. 81)
- "time is a natural guide to experience; it is the attribute that comes closest to a universal skeleton-key for stored experience" (p. 81)
- Scale: "on the order of 5,000 documents (perhaps a year or two of documents for the average user)" ... "lifestreams of 20,000 documents; that may well be the limit for our current architecture." (p. 85)
- No user study or retrieval measurement is reported (pp. 80 to 86).

## LongMemEval (Wu et al., ICLR 2025) — note longmemeval-2410.10813.md

Links: https://arxiv.org/abs/2410.10813 ; read: https://arxiv.org/pdf/2410.10813v2 (CC BY 4.0)

- "LongMemEval_S with approximately 115k tokens per problem and LongMemEval_M with 500 sessions (around 1.5 million tokens)." ... "long-context LLMs show a 30%∼60% performance drop on LongMemEval_S, and manual evaluations reveal that state-of-the-art commercial systems only achieved 30%∼70% accuracy in a setting much simpler" (p. 2)
- "Each session can be further decomposed into rounds: one user message followed by one assistant response." (p. 4)
- "decomposing sessions into rounds significantly enhances reading performance with GPT-4o as the reader" (p. 8)
- Key expansion: "the compressed information is concatenated with the original value to form the key during indexing. This approach, particularly when using user facts, yielded an average improvement of 9.4% in recall@k and 5.4% in final accuracy across all models." (p. 9)
- Table 3 (rounds): K = V Recall@5 0.582, Recall@10 0.692; K = V + fact Recall@5 0.644, Recall@10 0.784 (p. 9)
- Footnote 4: "We also experimented with merging at the retrieval stage by combining the ranks from different pathways, but it underperformed compared to indexing-stage merging." (p. 9)
- Time: "values are additionally indexed by the dates of the events they contain. During retrieval, an LLM MT extracts a time range for time-sensitive queries" ... "this simple design improves recall by an average of 11.3% when using rounds as the value and by 6.8% when using sessions as the value." (p. 9)
- "In the reading stage, the retrieved items are always sorted by their timestamp" (p. 8)

## Abstract-only items (not checked against a PDF, not filed)

- Bergman, Beyth-Marom, Nachmias, Gradovitch and Whittaker, "Improved search engines and navigation preference in personal information management", ACM TOIS 26(4), 2008, https://doi.org/10.1145/1402256.1402259. Abstract, as quoted in search results: "on average, users estimated that they used navigation for 56-68% of file retrieval events but searched for only 4-15% of events." ACM's PDF returned 403 to our fetches.
- Bergman and Dvir, "File hyper-searching explained", Human–Computer Interaction 41, pages 206 to 232 (online 2024-08-04), https://doi.org/10.1080/07370024.2024.2379838 (open access, CC BY-NC-ND per Semantic Scholar). Abstract (Semantic Scholar API): "On average, the search percentage in the retrieval task for the hyper-searchers (67%) was over 13 times higher than for the control group (5%)." ... "their average navigation failure percentage (23%) was almost 4 times higher than the control group (6%)". The publisher blocked our PDF fetch.
- Fitchett and Cockburn, "AccessRank: predicting what users will do next", CHI 2012, https://doi.org/10.1145/2207676.2208380, and "An empirical characterisation of file retrieval", IJHCS 74 (2015), pages 1 to 13, https://doi.org/10.1016/j.ijhcs.2014.10.002. Neither PDF was reachable (ACM and the University of Canterbury repository blocked automated fetches); no numbers from them are used.
- HippoCamp (arXiv 2604.01221, April 2026), https://arxiv.org/abs/2604.01221. Abstract: a benchmark of "42.4 GB of data across over 2K real-world files" with 581 QA pairs; "even the most advanced commercial models achieve only 48.3% accuracy in user profiling, struggling particularly with long-horizon retrieval and cross-modal reasoning within dense personal file systems."
- FileGram (arXiv 2604.04901, April 2026), https://arxiv.org/abs/2604.04901. Abstract: agent memory "that builds user profiles directly from atomic actions and content deltas rather than dialogue summaries"; "FileGramBench remains challenging for state-of-the-art memory systems".
- LSFS, "From Commands to Prompts: LLM-based Semantic File System for AIOS" (arXiv 2410.11843; ICLR 2025), https://arxiv.org/abs/2410.11843. Search-result summary of the ICLR abstract: "at least 15% retrieval accuracy improvement with 2.1× higher retrieval speed in the semantic file retrieval task compared with the traditional file system". Not checked.
