# Delivering a working first version by a fixed deadline: practice, evidence, and rules an agent harness could follow

Notes compiled 2026-12-06 for the sidecar harness design: given a design plan and a deadline ("done in 1 day"), triage to the smallest end-to-end slice that works, fit it to the time with a margin, build it first, re-plan by cutting scope rather than overrunning, and fill the remaining time with extras. In each section, "Evidence" means studies or data. "Practitioner prescriptions" means method handbooks and experience reports. Page numbers for Flyvbjerg (2006) refer to the arXiv manuscript (pages "x/32"). The printed version is Project Management Journal 37(3):5-15.

## 1. Timeboxing (DSDM, Scrum) and MoSCoW: what they prescribe, and what evidence supports them

### Takeaway
DSDM and Scrum both fix the time and let scope flex inside it. DSDM adds numbers: Must Haves at no more than about 60% of the effort, Could Haves at about 20% as the first contingency to drop, and a structured timebox split of about 10-20% investigation, 60-80% refinement and 10-20% consolidation. These are practitioner heuristics. I found no controlled study that validates the 60/20 split or timeboxing itself. The indirect evidence (software overrun base rates, deadline and time-pressure studies) fits the size of the contingency, but is mixed on deadlines.

### Cited Findings
**Practitioner prescriptions (DSDM, MoSCoW)**
- Must Have stands for the "Minimum Usable SubseT" of requirements that the project guarantees to deliver. The test is "what happens if this requirement is not met?": if the answer is to cancel, it is a Must. A second test asks whether you would stop deployment the night before if it were missing. A requirement with a manual workaround is not a Must. — [Agile Business Consortium, "What is MoSCoW Prioritization?" (28 May 2026; draws on the DSDM handbook ch. 10)](https://www.agilebusiness.org/?p=1907)
- Should Haves are important but not vital: leaving one out is painful, but the solution stays viable. Could Haves are the main contingency pool and the first items dropped when the deadline is at risk (paraphrase). Won't Haves for this timeframe are recorded in the Prioritised Requirements List so they cannot be informally reintroduced. — [Agile Business Consortium](https://www.agilebusiness.org/?p=1907)
- Effort split: "typically no more than 60% Must Have effort" and "typically around 20% Could Have effort". Should Haves take the rest; the split is for each team to agree. The source reasons that anything other than a Must is contingency, so keeping Musts at or below 60% builds confidence that they will be delivered. — [Agile Business Consortium](https://www.agilebusiness.org/?p=1907)
- The 60% is measured on effort, not on the count of requirements. — [St Andrews digital communications blog, quoting the DSDM handbook (2016)](https://digitalcommunications.wp.st-andrews.ac.uk/2016/08/05/moscow-prioritisation-is-on-effort/). A reader's note gives a conflicting 70% Must / 30% buffer split; the official sources say 60%. — [Goodreads note (unreliable)](https://www.goodreads.com/notes/18683776-agile-estimating-and-planning/21799523-udaykiran-joshi/c4c77542-bcea-43a3-bc4e-c4b870cf84fa)
- Musts above about 60% risk failure unless all of these hold: the estimates are known to be accurate, the approach is well understood, the team is "performing" (Tuckman), and the environment is understood and low-risk. Believing everything is a Must is often a sign of insufficient decomposition, so break requirements down and re-prioritise the parts (paraphrase). — [Agile Business Consortium](https://www.agilebusiness.org/?p=1907)
- Priorities exist at three levels: project, increment and timebox. At timebox level, most requirements are Won't Have for that timebox (paraphrase). Priorities are reviewed at least at the end of each timebox and each increment. — [Agile Business Consortium](https://www.agilebusiness.org/?p=1907)
- DSDM structured timebox: Kick-off, then Investigation (about 10-20% of the timebox, building a firm foundation for the rest of the timebox), then Refinement (about 60-80%, where most development happens), then Consolidation (about 10-20%, carrying out the actions from the Refinement review), then Close-out. Kick-off and close-out have no percentages. — [DSDM Agile Project Framework ch. 13 "Timeboxing" (seen only as a search snippet; the page returned 404 when fetched)](https://www.agilebusiness.org/page/ProjectFramework_13_Timeboxing)

**Practitioner prescriptions (Scrum Guide 2020)**
- Sprints "are fixed length events of one month or less to create consistency". During a Sprint, "Scope may be clarified and renegotiated with the Product Owner as more is learned" (section "The Sprint"). — [Scrum Guide 2020](https://scrumguides.org/scrum-guide.html)
- "The Sprint Goal is the single objective for the Sprint", and it "provides flexibility in terms of the exact work needed to achieve it". When the work turns out different from what was expected, the Developers "collaborate with the Product Owner to negotiate the scope of the Sprint Backlog within the Sprint" (sections "Sprint Goal" and "Sprint Backlog"). — [Scrum Guide 2020](https://scrumguides.org/scrum-guide.html)
- Sprint Planning is timeboxed to at most eight hours for a one-month Sprint. The Daily Scrum is a 15-minute event. "Only the Product Owner has the authority to cancel the Sprint." — [Scrum Guide 2020](https://scrumguides.org/scrum-guide.html)
- "Work cannot be considered part of an Increment unless it meets the Definition of Done"; work that does not meet it "cannot be released or even presented at the Sprint Review" (section "Increment"). — [Scrum Guide 2020](https://scrumguides.org/scrum-guide.html)

**Evidence (studies, data)**
- Software overrun base rate: 60-80% of projects have effort and/or schedule overruns, and the average effort overrun is about 30-40%. — [Moløkken-Østvold & Jørgensen, "A Review of Surveys on Software Effort Estimation", ISESE 2003](https://www.simula.no/research/review-surveys-software-effort-estimation); [IEEE record](https://doi.org/10.1109/ISESE.2003.1237981)
- Deadlines: self-imposed deadlines helped people control procrastination but were less effective than externally imposed, evenly spaced deadlines. — [Ariely & Wertenbroch 2002, Psychological Science 13(3)](https://pubmed.ncbi.nlm.nih.gov/12009041/). A replication of Study 2 reports "our results do not replicate those of the original article". — [Replication, Psychological Science](https://journals.sagepub.com/doi/full/10.1177/09567976261460772). A separate working paper found no benefit from externally imposed deadlines in its own studies. — [Univ. of Hawaii WP 10-12](https://www.economics.hawaii.edu/research/workingpapers/WP_10-12.pdf)
- Time pressure in software engineering (systematic review of 102 papers): most high-quality studies report higher productivity and lower quality under time pressure. The quality effect shows up most often in quality assurance. Knowledge moderates the effect, tight deadlines hit algorithmic tasks harder, and the results conflict across studies. — [Kuutila, Mäntylä, Farooq & Claes 2020, Information and Software Technology 121 (preprint)](https://arxiv.org/pdf/1901.05771); [published record](https://urn.fi/urn:nbn:fi-fe2020041516665)

### Inferences
- The 60% Must cap leaves room for Musts to overrun by about 33% (0.2/0.6) before any Should is cut, if Coulds are 20%. They can overrun by about 67% (0.4/0.6) before the box is blown, with every non-Must dropped. The 30-40% average software overrun falls almost exactly into the Could pool. So the heuristic looks roughly calibrated to software base rates. This is my arithmetic, not a DSDM claim.
- For an 8-hour box: at most about 4.8 h of Must effort and about 1.6 h of Coulds. Using DSDM's split, about 1-1.5 h of investigation (the skeleton), about 5-6 h of refinement, and about 1-1.5 h of consolidation (verification and handoff).
- The Must tests translate directly into agent rules: "if this is missing at the deadline, is the delivery worthless?" and "does a workaround exist?" (if yes, it is not a Must).
- For "done in 1 day", most of a large design plan is "Won't Have this time" at the timebox level. Recording those items explicitly keeps the agent from re-introducing them.
- Time pressure mostly costs quality, through QA. An agent's cut rule should therefore protect verification (the Definition of Done) and cut scope instead.

### Gaps
- I could not fetch the DSDM handbook chapters 10 (MoSCoW) or 13 (Timeboxing) directly (HTTP 404). The figures come from the Agile Business Consortium article and a search snippet of ch. 13. The DSDM principle "Deliver on time" and its exact wording were not verified.
- I found no controlled or quantitative evaluation of MoSCoW's 60/20 rule or of DSDM/Scrum timeboxes on delivery dates. I did not check Standish CHAOS "agile succeeds more" claims, and they are methodologically contested (see section 3).

## 2. Walking skeleton, tracer bullets and MVP: choosing the thinnest end-to-end slice, then thickening it

### Takeaway
The walking skeleton (Cockburn; Freeman & Pryce) and tracer code (Hunt & Thomas) are kept, production-path code. They connect every major component end to end first, then thicken one feature or use case at a time. Ries's MVP is about learning with the least effort, and need not be working software. For a deadline-bound agent, the walking skeleton is the right model. Shape Up adds selection criteria for the first piece (core, small, novel), "start in the middle", and "stub everything else". The support is practitioner experience, not experiment.

### Cited Findings
**Practitioner prescriptions**
- Cockburn's definition: "A Walking Skeleton is a tiny implementation of the system that performs a small end-to-end function." The same source says he coined the term in the 1990s, wrote it up on his site in 2008, and that building one takes from 20 minutes to 2 weeks. — [Ben's Guide, "Walking Skeleton" (secondary; Cockburn's page returned 404)](https://bensguide.substack.com/p/walking-skeleton)
- Freeman & Pryce, *Growing Object-Oriented Software, Guided by Tests* (2009), ch. 4 "Kick-Starting the Test-Driven Cycle", section "First, Test a Walking Skeleton" (p. 32): a walking skeleton is "an implementation of the thinnest possible slice of real functionality that we can automatically build, deploy, and test end-to-end". Chapter 10, "The Walking Skeleton", builds one for the worked example. — [York review quoting the book](https://www-users.york.ac.uk/~ss44/books/pages/p/NatPryce.htm); [O'Reilly ch. 4](https://www.oreilly.com/library/view/growing-object-oriented-software/9780321574442/ch04.html); [O'Reilly ch. 10](https://www.oreilly.com/library/view/growing-object-oriented-software/9780321574442/ch10.html)
- Hunt & Thomas on tracer bullets (interview, 21 Apr 2003). Tracer bullets are for when "your target is moving, or if you don't know all the factors", and "The more quickly you can get feedback, the less change you need to get back on target". The start is "a skeleton application, in which one thin line of execution goes end to end"; then "you might start adding one feature at a time, where each feature implements one use case". As the application grows, "it will be increasingly harder and harder to make gross changes". — [Artima, "Tracer Bullets and Prototypes", Part VIII](https://www.artima.com/articles/tracer-bullets-and-prototypes)
- Prototypes are different. Hunt: "Prototypes are for your learning." Thomas: "Prototypes are designed to be thrown away"; a prototype "is all facade". On users: "The sheer act of delivering the first release is going to make the user realize" what they actually wanted. — [Artima](https://www.artima.com/articles/tracer-bullets-and-prototypes)
- In the book, tracer bullets sit in ch. 2 "A Pragmatic Approach" (1st ed., 1999) and Topic 12 "Tracer Bullets" (20th anniversary ed., 2019). — [Iteration podcast notes, ch. 2](https://dev.to/iteration-podcast/tracer-bullets); [Full Stack Hub, Topic 12](https://fullstackhub.substack.com/p/the-pragmatic-programmer-12-tracer). If you cannot bring yourself to throw a prototype away, stop prototyping and write tracer code. — [Jeff Atwood, "The Prototype Pitfall"](https://blog.codinghorror.com/the-prototype-pitfall/)
- Ries (3 Aug 2009): "the minimum viable product is that version of a new product which allows a team to collect the maximum amount of validated learning about customers with the least effort". Also: "MVP, despite the name, is not about creating minimal products", and "If your goal is simply to scratch a clear itch or build something for a quick flip, you really don't need the MVP." — [Ries, "Minimum Viable Product: a guide"](http://www.startuplessonslearned.com/2009/08/minimum-viable-product-guide.html)
- Kniberg (25 Jan 2016) shows two ways to deliver a car. The anti-pattern delivers parts (a front tyre) that the customer cannot use and that give no feedback. The pattern delivers usable steps: skateboard, bicycle, motorbike, car. The "Earliest Testable Product" is "the first release that customers can actually do something with". The "Earliest Usable Product" is "the first release that early adopters will actually use, willingly". The "Earliest Lovable Product" is "the first release that customers will love". His key question: "What is the cheapest and fastest way we can start learning?" — [Kniberg, "Making sense of MVP"](https://blog.crisp.se/2016/01/25/henrikkniberg/making-sense-of-mvp)
- Shape Up ch. 11, "Get One Piece Done": teams should "aim to make something tangible and demoable early—in the first week or so". That "requires integrating vertically on one small piece of the project instead of chipping away at the horizontal layers". Otherwise "Lots of things are done but nothing is _really_ done". — [Shape Up ch. 11](https://basecamp.com/shapeup/3.2-chapter-11)
- Shape Up ch. 11 on choosing the first piece. "Start in the middle": one team "jumped straight into the middle where the interesting problem was and stubbed everything else to get there", using plain HTTP Auth and hard-coded data. The criteria are core (central to the concept), small (finishable in a few days) and novel: "If two parts of the project are both core and small, prefer the thing that you've never done before." Also "First make it work, then make it beautiful." In one example, a visibility toggle was wired up before the access rules existed and demoed three days in. — [Shape Up ch. 11](https://basecamp.com/shapeup/3.2-chapter-11)
- Shape Up ch. 13: tracking uphill (unknown) and downhill (known) work "motivates the team to push the scariest work uphill first". — [Shape Up ch. 13 "Show Progress"](https://basecamp.com/shapeup/3.4-chapter-13)

**Evidence (studies, data)**
- Hackathons, where the outcome measured is continuation rather than meeting a deadline: teams that focused on a functioning prototype, and on ideas related to existing products, were associated with project continuation. — [Leemet et al. 2021, corporate hackathon series](https://alexandernolte.github.io/download/Leemet%20et%20al.%20(2021)%20Utilizing%20Hackathons%20to%20Foster%20Sustainable%20Product%20Innovation%20The%20Case%20of%20a%20Corporate%20Hackathon%20Series.pdf). Teams cannot be expected to build a fully functioning product in a hackathon, and intense time pressure requires realistic expectations and goals. — [Pe-Than et al., "Designing Corporate Hackathons With a Purpose"](https://researchgate.net/profile/Ei-Pa-Pa-Pe-Than/publication/326337659_Designing_Corporate_Hackathons_With_a_Purpose/links/5e7538484585157b9a4d9de6/Designing-Corporate-Hackathons-With-a-Purpose.pdf). Both come from search excerpts.
- An engineering observation on AI agents: without structure, the agent "tended to try to do too much at once—essentially to attempt to one-shot the app", and ran out of context mid-feature (see section 7). — [Anthropic, "Effective harnesses for long-running agents" (26 Nov 2025)](https://www.anthropic.com/engineering/effective-harnesses-for-long-running-agents)

### Inferences
- A selection procedure for the agent's first slice:
  1. List the components the plan touches.
  2. Pick one user-visible path that crosses all of them (core).
  3. Among candidates, prefer the path through the riskiest or novel component (novel; scariest work uphill first).
  4. Stub everything else (auth, config, secondary flows, polish).
  5. Size it to about 15-20% of the box. Supporting figures: DSDM investigation is 10-20%; Shape Up's "first week or so" of six is about 17%; Cockburn's range is 20 minutes to 2 weeks.
  6. The slice must be automatically buildable and testable end to end (GOOS), so the harness has a check command from the first milestone onward.
- Thicken one use case per slice (Hunt), and end each slice in a runnable, committed state (section 5).
- Ordering by MVP or Earliest Usable Product suits the extras phase (what adds the most value or learning next). It does not suit the first slice, whose job is to prove the system works end to end.
- The tracer-versus-prototype distinction matters for an agent: the skeleton is kept, so it should carry real structure and checks, not throwaway facade code.

### Gaps
- I could not read Cockburn's own page (404) or the *Crystal Clear* (2004) text. The often-quoted continuation ("It need not use the final architecture, but it should link together the main architectural components...") is unverified here, as is the chapter location in *Crystal Clear*.
- I found no empirical study comparing walking-skeleton-first with layer-first development on schedule outcomes.
- I did not research Cockburn's "Elephant Carpaccio" slicing exercise, which bears on how thin a slice can be.
- I did not verify the book wording of Ries's later definition (*The Lean Startup*, 2011, ch. 6).

## 3. Fixed time with variable scope, versus fixed scope: evidence on outcomes (DSDM, Shape Up, hackathons)

### Takeaway
Shape Up gives the clearest prescription: an appetite (a time budget) set before design, scope shaped to fit it, and a "circuit breaker" that denies extensions by default. The support is mostly practitioner experience (Basecamp's "years of experimentation"), plus at least one team's negative report that the appetite turned into a target duration. Hackathon research measures continuation, not on-time delivery. I found no controlled comparison of fixed-time and fixed-scope delivery.

### Cited Findings
**Practitioner prescriptions**
- "You can think of the appetite as a time budget for a standard team size." A small batch is "one designer and one or two programmers" for "one or two weeks"; a big batch is "a full six-weeks". "This principle, called 'fixed time, variable scope,' is key to successfully defining and shipping projects." "Estimates start with a design and end with a number. Appetites start with a number and end with a design." "The best is relative to your constraints." Narrow the problem first: "What's really going wrong?" — [Shape Up ch. 3 "Set Boundaries"](https://basecamp.com/shapeup/1.2-chapter-03)
- On cycle length: "two weeks is too short to get anything meaningful done"; "Six weeks is long enough to finish something meaningful and still short enough to see the end from the beginning". A two-week cool-down with "no scheduled work" follows each cycle. — [Shape Up ch. 8 "The Betting Table"](https://basecamp.com/shapeup/2.2-chapter-08)
- The circuit breaker: "Teams have to ship the work within the amount of time that we bet. If they don't finish, by default the project doesn't get an extension. We intentionally create a risk that the project—as pitched—won't happen." The reasons, paraphrased: it is "a circuit breaker that ensures one project doesn't overload the system"; failing to finish signals a shaping problem, so the work is reshaped rather than given more time; and hard deadlines push teams to own trade-offs and cut scope. — [Shape Up ch. 8](https://basecamp.com/shapeup/2.2-chapter-08)
- Extensions happen "in very rare cases", and only when both conditions hold. First, "the outstanding tasks must be true must-haves that withstood every attempt to scope hammer them". Second, "the outstanding work must be all downhill". Even then, "we still prefer to be disciplined and enforce the appetite for most projects". — [Shape Up ch. 14 "Decide When to Stop"](https://basecamp.com/shapeup/3.5-chapter-14)
- DSDM and Scrum also fix the time and flex the scope: Could Haves are dropped first, and Sprint scope is renegotiated (see section 1). — [Agile Business Consortium](https://www.agilebusiness.org/?p=1907); [Scrum Guide 2020](https://scrumguides.org/scrum-guide.html)

**Evidence (studies, data) and experience reports**
- Base rates for fixed-scope projects: one widely cited set of figures (Standish CHAOS, as of 1998) says 44% of projects finished on time, typical duration was 222% of plan and cost was 189% of budget. — [Wikipedia, Critical chain project management (citing Standish)](https://en.wikipedia.org/wiki/Critical_chain_project_management). Jørgensen & Moløkken-Østvold (2006) argue the 189% CHAOS overrun figure is not credible; other surveys suggest an average overrun of about 30%. — [Durham EBSE entry: "How large are software cost overruns? A review of the 1994 CHAOS report"](https://ebse.webspace.durham.ac.uk/ebse-bibliography/how-large-are-software-cost-overruns-a-review-of-the-1994-chaos-report/)
- A negative experience report on Shape Up: "'appetite' concept, intended as a maximum budget, often became a target duration", which encouraged scope creep and gold-plating. The cool-down "frequently turned into an administrative burden or parking lot for unfinished tasks". The team left Shape Up after two years. — [fooqux aggregator summary (AI-generated; Dec 2025) of scalex.dev, "2 years with Shape-Up, and why we switched back"](https://fooqux.com/article/1167). This is weak evidence, since the original post was not read.
- A warning from reference-class forecasting that bears on generous time budgets: "Reserves will be spent simply because they are there, as the saying goes in the construction business." Flyvbjerg recommends combining uplifts with tight contracts and incentives for cost control (p. 17). — [Flyvbjerg 2006, arXiv](https://arxiv.org/abs/1302.3642)
- Hackathons: the research shows "a disparity between the intention to continue projects after a hackathon and their actual continuation". — [Nolte, Pe-Than, Filippova et al. 2018, "You Hacked and Now What?"](https://alexandernolte.github.io/download/Nolte%20et%20al.%20(2018)%20You%20Hacked%20and%20Now%20What%20-%20Exploring%20Outcomes%20of%20a%20Corporate%20Hackathon.pdf). Functioning prototypes are associated with continuation, and teams need realistic goals under time pressure (see section 2). — [Leemet et al. 2021](https://alexandernolte.github.io/download/Leemet%20et%20al.%20(2021)%20Utilizing%20Hackathons%20to%20Foster%20Sustainable%20Product%20Innovation%20The%20Case%20of%20a%20Corporate%20Hackathon%20Series.pdf)
- Time pressure raises productivity and lowers quality in most high-quality studies, and the results conflict (see section 1). — [Kuutila et al. 2020](https://arxiv.org/pdf/1901.05771)

### Inferences
- For sidecar, "done in 1 day" is an appetite, not an estimate. The plan is reshaped to fit the box; the box is not stretched to fit the plan. "Appetites start with a number and end with a design."
- The circuit breaker becomes a default: at the deadline, the harness ships the last verified state and reports what was cut. Unfinished Musts become input for reshaping, not an automatic extension.
- The main risk of fixed time is Parkinson-style filling: the appetite becomes a target and reserves get spent. The "fill remaining time with extras" phase therefore needs to be explicit, ranked, and cut-able item by item (sections 6 and 7), not open-ended polishing.

### Gaps
- I found no controlled or quantitative study comparing fixed-time/variable-scope with fixed-scope delivery on outcomes such as on-time rate or delivered value. Shape Up's evidence is Basecamp's own account.
- Hackathon studies do not measure whether planned scope was delivered on time, so they are only indirect evidence.

## 4. Estimation bias: the planning fallacy, Parkinson's law and student syndrome, critical chain buffers, reference-class forecasting

### Takeaway
People reliably underestimate durations. Even their "worst case" and "99% sure" dates come too early, and awareness of the bias does not fix it. What helps is the outside view (reference-class forecasting), tying predictions to actual past durations, unpacking tasks, and asking "how long will X take?" instead of "how much fits in Y?". Buffers should be sized from distributions and pooled at the end (critical chain), but critical chain's 50% rule is a heuristic without controlled evidence. LLM agents differ: they overestimate their own run time by 3-10x and lack a sense of elapsed time unless given timestamps. A harness should therefore measure durations, not ask the model for them.

### Cited Findings
**Evidence: the planning fallacy**
- Kahneman & Tversky (1979b) found errors of judgment to be "systematic and predictable rather than random", and found that awareness of an illusion "does not by itself produce a more accurate perception of reality" (1979b: 314). Their advice: "The analysts should therefore make every effort to frame the forecasting problem so as to facilitate utilizing all the distributional information that is available" (1979b: 316). Lovallo & Kahneman (2003: 58) name the "planning fallacy" and attribute it to the "inside view". (Flyvbjerg 2006, p. 6.) — [Flyvbjerg 2006, arXiv](https://arxiv.org/abs/1302.3642)
- Buehler, Griffin & Ross (1994), Study 1 (senior theses): the average prediction was 33.9 days, with a "best case" of 27.4 and a "worst case" of 48.6. The average actual was 55.5 days, and about 30% finished by their predicted time. — [Wikipedia, Planning fallacy](https://en.wikipedia.org/wiki/Planning_fallacy); [Buehler et al. 1994, JPSP 67(3):366-381](https://doi.org/10.1037/0022-3514.67.3.366)
- In the same paper, people focus on plan-based scenarios rather than relevant past experience, and they attribute past failures to external, transient and specific factors. In Study 4, the optimistic bias was eliminated for participants told to connect relevant past experiences with their predictions. — [Buehler et al. 1994 (PDF)](https://bear.warrington.ufl.edu/brenner/mar7588/Papers/buehler-et-al-1994.pdf), per the abstract as seen in search excerpts
- Buehler, Griffin & Ross (1995), personal academic projects: 13% finished by their 50%-probability date, 19% by their 75% date and 45% by their 99% date. — [Wikipedia, Planning fallacy](https://en.wikipedia.org/wiki/Planning_fallacy); [European Review of Social Psychology 6:1-32](https://doi.org/10.1080/14792779343000112)
- Reported remedies include unpacking (Kruger & Evans 2004, "If you don't want to be late, enumerate: Unpacking reduces the planning fallacy"), segmentation (Forsyth 2008, influential but cognitively demanding) and implementation intentions (Koole & Van't Spijker 2000). — [Wikipedia, Planning fallacy](https://en.wikipedia.org/wiki/Planning_fallacy); [Kruger & Evans DOI](https://doi.org/10.1016/j.jesp.2003.11.001); [Forsyth DOI](https://doi.org/10.3758/MC.36.4.791)
- Kahneman's curriculum story (Lovallo & Kahneman 2003: 61): the team's estimates ranged from 18 to 30 months. An expert asked about comparable teams recalled that about 40% gave up, and that the rest took between 7 and 10 years. The project took 8 years, and the curriculum was rarely used. (Flyvbjerg 2006, pp. 7-8.) — [Flyvbjerg 2006](https://arxiv.org/abs/1302.3642)
- Brief outside-view information improves forecasts. Students expected to outperform 84% of their peers; a group first asked about entrance scores lowered its expected-performance ratings by 20%, which is "still overconfident" but much more realistic (pp. 8-9). — [Flyvbjerg 2006](https://arxiv.org/abs/1302.3642)

**Evidence: software estimation**
- Request format matters (Jørgensen & Halkjelsvik 2010, Journal of Systems and Software). Professionals asked "How much can be completed in Y work-hours?" gave much more optimistic estimates than those asked "How much effort is required to complete X?". The authors attribute this to anchoring, and advise project managers and clients not to use the first format. — [Simula record](https://www.simula.no/research/effects-request-formats-judgment-based-effort-estimation); [dblp](https://dblp.org/rec/journals/jss/JorgensenH10), per search excerpts
- 60-80% of software projects overrun effort and/or schedule; the average effort overrun is about 30-40%. Most estimates are expert judgment. — [Moløkken-Østvold & Jørgensen 2003](https://www.simula.no/research/review-surveys-software-effort-estimation)
- The broad review is Halkjelsvik & Jørgensen (2012), "From Origami to Software Development: a Review of Studies on Judgment-Based Predictions of Performance Time", Psychological Bulletin 138(2):238-271. I could not retrieve its findings. — [Simula listing](https://www.simula.no/research/origami-software-development-review-studies-judgment-based-predictions-performance-time)

**Evidence and practice: reference-class forecasting (Flyvbjerg 2006)**
- The three steps (p. 7): "(1) Identification of a relevant reference class of past, similar projects... broad enough to be statistically meaningful but narrow enough to be truly comparable"; "(2) Establishing a probability distribution for the selected reference class"; "(3) Comparing the specific project with the reference class distribution". Statistically, this means "regressing forecasters' best guess toward the average of the reference class and expanding their estimate of credible interval" (citing K&T 1979b: 326). — [Flyvbjerg 2006](https://arxiv.org/abs/1302.3642)
- The UK Department for Transport uplifts (pp. 12-13; Table 4, p. 24):

  | Project type | Uplift at 50% risk of overrun | Uplift at 80% certainty | Uplift at 10% risk |
  |---|---|---|---|
  | Roads (n = 172) | 15% | 32% | 45% |
  | Rail | 40% | 57% | 68% |
  | Fixed links | 23% | 55% | – |
  | IT system development | 10-200% (no distribution) | | |

  The IT range comes from Mott MacDonald (2002: 32), as a range with "no probability distribution available". All of these are capital-cost uplifts, not duration uplifts. — [Flyvbjerg 2006](https://arxiv.org/abs/1302.3642)
- Use the 50th percentile only for portfolios, where overruns and underruns offset. Use 80-90% "for instance in stand-alone projects with no access to additional funds beyond the approved budget" (p. 13). Lower uplifts are justified only with "evidence to substantiate that they would be significantly better at estimating" than the reference class (p. 13). The outside view's advantage "is most pronounced for non-routine projects" (p. 9). — [Flyvbjerg 2006](https://arxiv.org/abs/1302.3642)
- On the inside view: "When both forecasting methods are applied with equal skill, the outside view is much more likely to produce a realistic estimate" (p. 9). Of several hundred transport forecasts reviewed, "not one was a reference class forecast" (p. 9). — [Flyvbjerg 2006](https://arxiv.org/abs/1302.3642)

**Parkinson's law and student syndrome (mostly claims, little evidence found)**
- CCPM literature lists bad multitasking, student syndrome and Parkinson's law among sources of lost time (an uncited "30%"). It says tasks are "more likely to take more time than less time due to Parkinson's law" or student syndrome. — [Wikipedia, CCPM](https://en.wikipedia.org/wiki/Critical_chain_project_management)
- Related evidence and reports: "Reserves will be spent simply because they are there" (Flyvbjerg p. 17); an appetite that "often became a target duration" (fooqux summary of scalex.dev); and deadline studies with a failed replication (section 1). — [Flyvbjerg 2006](https://arxiv.org/abs/1302.3642); [fooqux](https://fooqux.com/article/1167); [replication](https://journals.sagepub.com/doi/full/10.1177/09567976261460772)

**Practitioner prescriptions: critical chain (Goldratt 1997) and its critique**
- Goldratt "suggested a practical and simple cut of 50% in the pessimistic duration" and "to schedule a buffer of 50% of the trimmed duration of the chain". Later work prefers risk-based sizing: the Cut-and-Paste Method versus the Root Square Error Method. Leach (2000) sizes a buffer as the square root of the sum of squares of (upper bound − lower bound) over the longest feeding chain. — [Ślusarczyk (yadda)](https://yadda.icm.edu.pl/baztech/element/bwmeta1.element.baztech-43fa0023-7455-4286-89a7-b97509e6d406/c/Slusarczyk.pdf); [Kołodziej (yadda)](https://yadda.icm.edu.pl/yadda/element/bwmeta1.element.baztech-71a592dd-e56b-4b6b-ab05-63a93892e955/c/Kolodziej_Determining_3_24.pdf), per search excerpts
- Tasks get "best guess" (50%) durations because "half of the tasks will finish early and half will finish late". The safety removed is "gathered in a buffer at the end of the project", and the buffer's end date is the delivery date given to stakeholders. Feeding buffers sit where non-critical chains join the critical chain; there are also resource buffers. A fever chart plots "the consumption of buffer as a function of project completion", and high consumption triggers recovery plans. — [Wikipedia, CCPM](https://en.wikipedia.org/wiki/Critical_chain_project_management)
- Claimed results: CCPM is "credited with achieving projects 10% to 50% faster and/or cheaper" than CPM/PERT (citing a PMI article). — [Wikipedia, CCPM](https://en.wikipedia.org/wiki/Critical_chain_project_management)
- Critiques: Raz, Barnes & Dvir (2003), "A Critical Look at Critical Chain Project Management", Project Management Journal 34(4):24-32, a critical analysis of CCPM in the light of the evidence in the research literature and in practice. — [BGU record](https://cris.bgu.ac.il/en/publications/a-critical-look-at-critical-chain-project-management-2/); [Dec 2001 draft on Scribd](https://es.scribd.com/document/63754223/A-Critical-Look-at-CCPM). Also Herroelen & Leus, "On the merits and pitfalls of critical chain scheduling". — [PMI (403 when fetched)](https://www.pmi.org/learning/library/merits-pitfalls-critical-chain-scheduling-1102). My searches turned up mostly descriptive or advocacy material, and no controlled evidence for the 50% rule.

**Evidence: AI agents' sense of time (details in section 7)**
- LLMs overestimate task durations by 4-7x before a task, and by 5-10x in multi-step agentic settings. — [Garikaparthi 2026, arXiv:2604.00010](https://arxiv.org/abs/2604.00010)
- Agents over-predict task time, worst on short tasks. With a clock tool, their retrospective estimates are nearly always right. — [Ofengenden & Andriushchenko, LessWrong (Aug 2026)](https://www.lesswrong.com/posts/eAbuPXbjakop5rSJx/your-agents-are-not-time-aware)

### Inferences
- **The margin sources converge on a pooled buffer of about 35-40% of the box (my arithmetic):**

  | Source | Implied share of the box for planned work |
  |---|---|
  | Buehler 1994 (actual/predicted = 55.5/33.9 ≈ 1.64) | ≈ 61% |
  | DSDM Must cap | ≤ 60% |
  | Goldratt (work C, buffer 0.5C) | 2/3 ≈ 67%, buffer 33% |
  | DfT 80th-percentile uplifts of 32-57% | ≈ 64-76% |
  | Software mean overrun of 30-40% | ≈ 71-77% (hits only the mean) |

  A default of "planned Must work ≤ about 60-65% of the box, with one buffer of about 35-40% at the end" is defensible until the harness has its own data. The IT range of up to 200% and Flyvbjerg's fat tails mean the buffer cannot absorb the tail. The cut rule and the circuit breaker must handle it.
- Pool the buffer at the end and own it in the harness. Do not pad tasks individually and do not expose the buffer to the agent as per-task allowance. This follows from critical chain plus Flyvbjerg's "reserves will be spent".
- Estimate per item, effort first ("how long does X take?"), then fit to the box. Do not ask "what can you finish in 1 day?", which is the optimistic format in Jørgensen & Halkjelsvik (2010). Unpack before estimating (Kruger & Evans).
- Reference class for an agent harness: log planned versus actual duration (and success) per slice type. After enough runs, set the buffer at the 80th percentile of the actual/planned ratio. This is Flyvbjerg's three steps, applied to the harness's own history, and the analog of Buehler's Study 4 (connecting past experience to the prediction).
- The direction of bias differs for agents. A model's own duration guess runs high (it imagines human-scale minutes), so trusting it could cause over-cutting. The real overrun mechanisms are different: one-shotting, running out of context, premature "done" (section 7). The harness should use measured history and observed success-versus-length data, not model self-estimates.

### Gaps
- I could not retrieve the findings of Halkjelsvik & Jørgensen (2012). Its reported results on task-size effects and request formats are unverified here.
- I found no controlled evidence for CCPM's 50% buffer rule, and did not read the conclusions of Raz et al. (2003) or Herroelen & Leus.
- I found no rigorous software-specific study of Parkinson's law in this session (for example, Abdel-Hamid & Madnick's system-dynamics work was not checked). "Student syndrome" is Goldratt's coinage, and I found no empirical source for its size.
- The Flyvbjerg/DfT uplifts concern capital cost, not duration. For IT they come only as a range without a distribution. I found no reference-class distribution of schedule overrun for small, day-scale software tasks.

## 5. Small batches and early integration: DORA and Accelerate, and the effect on delivering on time

### Takeaway
DORA prescribes batches that take "hours to a couple days", merged to trunk at least daily. It calls small batches "a necessary condition" for continuous integration and trunk-based development. Its 2024 data associate higher AI adoption with lower delivery throughput (−1.5%) and stability (−7.2%), which DORA links to neglect of basics such as small batch sizes. Its capability guidance says small batches amplify AI's positive effect on product performance. Reinertsen argues that large batches cause regenerative growth in cost and cycle time. None of these measures on-time delivery against a deadline directly.

### Cited Findings
**Evidence and research-based guidance**
- "Working in small batches is an essential principle in any discipline where feedback loops are important." Batches should be completable in "hours to a couple days", and features should take "no more than a few days to develop". "Any batch of code that takes longer than a week to complete and check is too big." Developers should check small releasable changes into trunk at least once per day. "This practice is a necessary condition for both continuous integration and trunk-based development." — [DORA capability: Working in small batches](https://dora.dev/capabilities/working-in-small-batches/)
- Pitfalls listed: "Not breaking up work into small enough pieces", and "Working in small batches but then regrouping the batches before sending them downstream for testing or release". DORA research is cited as finding that small batches "amplif[y] the positive impact of AI adoption on product performance". The page also notes that reviewing machine-generated code can carry a higher cognitive load per line. — [DORA capability](https://dora.dev/capabilities/working-in-small-batches/)
- DORA 2024 (22 Oct 2024): "As AI adoption increased, it was accompanied by an estimated decrease in delivery throughput by 1.5%, and an estimated reduction in delivery stability by 7.2%." Also: "improving the development process does not automatically improve software delivery — at least not without proper adherence to the basics of successful software delivery, like small batch sizes and robust testing mechanisms." A 25% increase in AI adoption was associated with +7.5% documentation quality, +3.4% code quality and +3.1% code review speed. — [Google Cloud blog, announcing the 2024 DORA report](https://cloud.google.com/blog/products/devops-sre/announcing-the-2024-dora-report). Secondary sources tie the −1.5% and −7.2% figures to a 25% increase in adoption. — [RedMonk](https://redmonk.com/rstephens/2024/11/26/dora2024/)
- DORA 2025, per press coverage: AI coding tools "no longer delay software delivery but still impact stability". — [TechTarget](https://www.techtarget.com/searchsoftwarequality/news/366631712/Google-DORA-Software-delivery-caught-up-to-AI-coding-tools) (secondary)
- Reinertsen: large batches produce regenerative feedback that massively increases development cost, development cycle time and risk of obsolescence (paraphrase from a search excerpt). — [Reinertsen, IPAC 2011 paper](https://accelconf.web.cern.ch/IPAC2011/papers/weib02.pdf). Megaprojects geometrically increase slippage. — [Reinertsen IPAC 2011 talk](https://accelconf.web.cern.ch/IPAC2011/talks/weib02_talk.pdf). Batch size is an economic trade-off between holding and transaction costs, with the advice to try cutting batch size by 33-50%. — [Scrum.org, "Batches in Scrum"](https://www.scrum.org/resources/blog/batches-scrum)

**Engineering reports (AI agents)**
- Incremental work was "critical to addressing the agent's tendency to do too much at once". Clean-state commits let the model "use git to revert bad code changes and recover working states". — [Anthropic, Effective harnesses (Nov 2025)](https://www.anthropic.com/engineering/effective-harnesses-for-long-running-agents)
- Building horizontally with AI yields "10,000 lines of code that have never actually run together"; "the 'working app' is an illusion". — [Dan Vega, "Stop Letting AI Build Horizontally" (18 Mar 2026)](https://www.danvega.dev/blog/stop-letting-ai-build-horizontally)

### Inferences
- For an agent, a "batch" is the diff between two verified states. Ending every slice with build, end-to-end check and commit means a shippable state exists at any moment. The deadline risk shrinks from "nothing works" to "fewer features".
- DORA's "longer than a week is too big" is scaled to multi-week projects. Scaled proportionally to a 1-day box, slices should be about 1-2 hours at most, smaller for weaker models (see METR in section 7). This scaling is my inference, not a DORA claim.
- AI makes batch-size problems worse (DORA 2024, Vega). That supports a harness rule capping slice size (time, diff size, files touched) and forbidding downstream regrouping, for example "commit at the end" instead of per slice.

### Gaps
- I did not verify *Accelerate*'s (2018) text on deployment frequency as a batch-size proxy, or Reinertsen's book wording (*Principles of Product Development Flow*, 2009, ch. 5, principles B1-B9).
- DORA measures throughput and stability, not schedule adherence. I found no study linking small batches to hitting fixed deadlines specifically.
- I read the 2025 DORA report only through press coverage.

## 6. Re-planning during the work: burn-down, cutting scope when behind, the "scope hammer"

### Takeaway
The practices converge. Measure progress by verified completion, not task counts or "% done". Watch for stuck work and how fast the buffer is burning. When behind, cut scope by asking explicit questions, never by cutting quality. Extend only in rare, specified cases. Burn-down and burn-up charts are endorsed as useful but subordinate to empiricism. I found no rigorous evidence that any particular tracking chart improves on-time delivery.

### Cited Findings
**Practitioner prescriptions**
- "Various practices exist to forecast progress, like burn-downs, burn-ups, or cumulative flows. While proven useful, these do not replace the importance of empiricism." — [Scrum Guide 2020](https://scrumguides.org/scrum-guide.html)
- Hill charts. "The uphill phase is full of uncertainty, unknowns, and problem solving"; "The downhill phase is marked by certainty, confidence, seeing everything, and knowing what to do." "To-do lists actually grow as the team makes progress", and it is "not meaningful to write '4 hours, or maybe 3 days' as the estimate". "Nobody wants to raise their hand to management and say 'I don't know how to solve this problem'"; "A dot that doesn't move is effectively a raised hand". — [Shape Up ch. 13 "Show Progress"](https://basecamp.com/shapeup/3.4-chapter-13)
- "Instead of comparing up against the ideal, compare down to baseline—the current reality for customers." On limits: "This forces the team to make trade-offs." Without a deadline, teams "could easily delay the project for changes that don't actually deserve the extra time". — [Shape Up ch. 14](https://basecamp.com/shapeup/3.5-chapter-14)
- Scope hammering is defined as "Forcefully questioning a design, implementation, or use case to cut scope and finish inside the fixed time box." On the word: "We use an even stronger word—hammering—to reflect the power and force it takes to repeatedly bang the scope so it fits in the time box." — [Shape Up ch. 14](https://basecamp.com/shapeup/3.5-chapter-14)
- Shape Up ch. 14 lists the questions to ask when cutting scope ([Shape Up ch. 14](https://basecamp.com/shapeup/3.5-chapter-14)):
  - "Is this a 'must-have' for the new feature?"
  - "Could we ship without this?"
  - "What happens if we don't do this?"
  - "Is this a new problem or a pre-existing one that customers already live with?"
  - "How likely is this case or condition to occur?"
  - "When this case occurs, which customers see it? Is it core—used by everyone—or more of an edge case?"
  - "What's the actual impact of this case or condition in the event it does happen?"
  - "When something doesn't work well for a particular use case, how aligned is that use case with our intended audience?"
- "Scope grows naturally." "Every project is full of scope we don't need." Teams need "the tools, authority, and responsibility to constantly cut it down". Nice-to-haves are "marked with a tilde (~)": "things to do if the team has extra time at the end and things to cut if they don't". — [Shape Up ch. 14](https://basecamp.com/shapeup/3.5-chapter-14)
- DSDM: Could Haves are the first items dropped when the deadline is at risk, and priorities are reviewed at least at the end of each timebox. — [Agile Business Consortium](https://www.agilebusiness.org/?p=1907)
- Critical chain: a fever chart tracks buffer consumption against project completion, and high consumption triggers recovery plans. — [Wikipedia, CCPM](https://en.wikipedia.org/wiki/Critical_chain_project_management)
- Brooks, *The Mythical Man-Month*, ch. 14 "Hatching a Catastrophe": "Milestones must be concrete, specific, measurable events, defined with knife-edge sharpness. Coding, for a counterexample, is '90% finished' for half of the total coding time." — [Fermat's Library excerpt](https://fermatslibrary.com/s/the-mythical-man-month); [O'Reilly ch. 14](https://www.oreilly.com/library/view/mythical-man-month-the/0201835959/ch14.xhtml). "How does a project get [to be late]? One day at a time." — [Cornell CS5150 slides attributing it to Brooks](https://www.cs.cornell.edu/courses/cs5150/2018sp/slides/5-project.pdf) (weak attribution)

**Evidence and engineering reports**
- Agents "declare the job done" prematurely, and mark features complete without end-to-end verification. Anthropic's fixes:
  - A feature list in which every item starts as `"passes": false`, and agents may change only that field.
  - "It is unacceptable to remove or edit tests because this could lead to missing or buggy functionality."
  - JSON rather than Markdown, because the model is less likely to overwrite JSON inappropriately.

  — [Anthropic, Effective harnesses (Nov 2025)](https://www.anthropic.com/engineering/effective-harnesses-for-long-running-agents)
- An early failure mode was "agents continuing when they already had sufficient results". — [Anthropic, multi-agent research system (13 Jun 2025)](https://www.anthropic.com/engineering/multi-agent-research-system)
- Time pressure lowers quality, mostly in QA (section 1). Cutting verification is therefore the default failure when behind. — [Kuutila et al. 2020](https://arxiv.org/pdf/1901.05771)

### Inferences
- Measure progress as the count of Must items whose check passes, which is binary. Do not use "% done" or the model's self-report, given Brooks's 90% syndrome, Anthropic's premature-victory failure mode, and poorly calibrated self-scoring (section 7).
- A hill-chart analogue for agents: tag each slice uphill (open unknowns) or downhill (known execution). A slice still uphill after its time estimate is a "raised hand". Cut it, stub it, or swap it for a simpler path.
- Re-plan at fixed checkpoints, for example 25/50/75% of the box, comparing the fraction of buffer consumed with the fraction of Musts passing (a fever chart). When buffer burn outpaces progress, scope-hammer in this order:
  1. ~ nice-to-haves
  2. Coulds
  3. Shoulds
  4. shrink Musts using the Shape Up questions (edge cases, pre-existing problems, rare conditions)
  5. never cut the checks or the Definition of Done
- No extension by default. Extension is allowed only if the remaining work is a true must-have and downhill. For an agent, "downhill" could mean no open unknowns and the remaining slices are similar to ones already completed. Even then it should be bounded and reported.

### Gaps
- I found no empirical comparison of burn-down charts, hill charts and fever charts on delivery outcomes.
- I did not verify Brooks's law ("adding manpower to a late software project makes it later"), or whether parallel subagents are subject to an analogous coordination cost.
- Shape Up ch. 12 "Map the Scopes" (organizing work into scopes) was not read.

## 7. Turning these into explicit rules for an AI agent, and 2024-2026 writing that applies them to agents

### Takeaway
Recent agent work keeps rediscovering these practices:
- Anthropic's long-running harness uses a feature list with binary pass flags and one-feature-at-a-time increments.
- Anthropic's research system embeds explicit effort-scaling rules, because agents misjudge effort.
- Google's Budget Tracker shows that agents need continuous budget awareness to use a budget well.
- 2026 studies show that LLMs have no reliable sense of their own durations (they overestimate by 3-10x), but are calibrated when given timestamps or a clock.
- Practitioners in 2026 push tracer bullets and vertical slices as the main rule for shaping work.

I found no source that formally applies MoSCoW, critical chain buffers, or Shape Up's appetite and circuit breaker to AI agents. That synthesis is open, and a draft follows under Inferences.

### Cited Findings
**Evidence (studies, data)**
- METR (19 Mar 2025): the 50% time horizon is the length of tasks, "measured by how long they take human professionals", that agents complete with 50% reliability. It doubled about every 7 months over 6 years. Models had "almost 100% success rate on tasks taking humans less than 4 minutes", but succeeded "<10% of the time on tasks taking more than around 4 hours". Caveats: results depend on task suites and methodology; SWE-bench Verified shows a doubling time under 3 months; the figures are dated, and METR has since released Time Horizon 1.1. — [METR, Measuring AI Ability to Complete Long Tasks](https://metr.org/blog/2025-03-19-measuring-ai-ability-to-complete-long-tasks/)
- METR randomized trial (10 Jul 2025): 16 experienced open-source developers, 246 real issues of about 2 hours each, randomized to AI allowed or disallowed. With AI allowed, "they take 19% longer". Developers "expected AI to speed them up by 24%" and afterwards "still believed AI had sped them up by 20%". — [METR study](https://metr.org/blog/2025-07-10-early-2025-ai-experienced-os-dev-study/); [arXiv:2507.09089](https://arxiv.org/abs/2507.09089). METR's 24 Feb 2026 update says the earlier result no longer describes current tools. A larger follow-up suffered severe selection effects, and METR believes developers are now likely sped up more than in early 2025; it is redesigning the study. — [METR uplift update (via search excerpt)](https://metr.org/blog/2026-02-24-uplift-update/)
- "Can LLMs Perceive Time?" (Garikaparthi, 2026; 68 tasks, four model families). Pre-task duration estimates overshoot by 4-7x (p < 0.001), with models predicting "human-scale minutes for tasks completing in seconds". Relative ordering on counter-intuitive pairs was at or below chance (GPT-5: 18%). Post-hoc estimates were off by about an order of magnitude. Errors were 5-10x in multi-step agentic settings. The author attributes this to propositional knowledge of durations without experiential grounding. It is an ICLR 2026 workshop paper. — [arXiv:2604.00010](https://arxiv.org/abs/2604.00010)
- "Your Agents Are Not Time Aware" (Ofengenden & Andriushchenko, MATS, 14 Aug 2026; AgentTime, 235 tasks from 18 benchmarks, Claude Code and Codex sessions):
  - "Agents consistently over-predict task time"; for example 3.1x (Fable) and 9.9x (GPT-5.6 Sol) on successful runs. The post's summary gives 3x and 7x, which is inconsistent.
  - "Error is worst on short tasks."
  - Agents with a clock tool were nearly always right in retrospect; "When stripping traces of timestamps, the error doubles."
  - Codex "works for thirty minutes and then simply stops, almost regardless of task complexity".
  - "Self-scoring remains hard."

  It is a blog post, not peer-reviewed. — [LessWrong](https://www.lesswrong.com/posts/eAbuPXbjakop5rSJx/your-agents-are-not-time-aware)
- Budget awareness (Liu et al., Google; 21 Nov 2025, COLM 2026). "Simply increasing the tool-call budget fails to improve performance", because agents lack "budget awareness" and quickly hit a performance ceiling. The proposed "Budget Tracker" plug-in gives continuous budget awareness. BATS (Budget-Aware Test-time Scaling) adapts planning and verification to the remaining budget and gives "more favorable scaling curves". The study covers web-search agents. — [arXiv:2511.17006](https://arxiv.org/abs/2511.17006)
- DORA 2024: AI adoption was associated with −1.5% throughput and −7.2% stability, absent basics like small batches (section 5). — [Google Cloud blog](https://cloud.google.com/blog/products/devops-sre/announcing-the-2024-dora-report)

**Engineering reports (Anthropic; vendor experience, not controlled studies)**
- Long-running harness (Justin Young, 26 Nov 2025). Failure modes: one-shotting, running out of context mid-feature, later sessions that "declare the job done", features marked complete without end-to-end testing, and broken or undocumented state.
  - An initializer agent writes a JSON feature list ("over 200 features" for a claude.ai clone, each `"passes": false`), an `init.sh`, a `claude-progress.txt` and an initial git commit.
  - Each coding session reads the logs and progress file, picks the highest-priority unfinished feature, runs a basic end-to-end test first to catch broken state, works "on only one feature at a time", tests like a user via browser automation ("dramatically improved performance"), and ends with a commit and a progress update in a "clean state".

  — [Anthropic, Effective harnesses for long-running agents](https://www.anthropic.com/engineering/effective-harnesses-for-long-running-agents)
- Multi-agent research system (13 Jun 2025): "Agents struggle to judge appropriate effort for different tasks, so we embedded scaling rules in the prompts." The rules: "Simple fact-finding requires just 1 agent with 3-10 tool calls"; "direct comparisons might need 2-4 subagents with 10-15 calls each"; "complex research might use more than 10 subagents". Failure mode: "agents continuing when they already had sufficient results". "Each subagent needs an objective, an output format, guidance on the tools and sources to use, and clear task boundaries." The team favoured "instilling good heuristics rather than rigid rules". — [Anthropic, multi-agent research system](https://www.anthropic.com/engineering/multi-agent-research-system)

**Practitioner writing (2025-2026)**
- Dan Vega (18 Mar 2026) names the failure mode "horizontal generation at machine speed". His remedy is tracer bullets, "the thinnest possible slice of functionality that touches every layer of your architecture".
  - Write tasks as user stories, so "the agent works vertically by default".
  - Example prompt: "Don't give me the full implementation. Give me the thinnest possible working slice that proves this architecture holds."
  - Commit the slice as a known-good baseline, then build outward.

  — [danvega.dev](https://www.danvega.dev/blog/stop-letting-ai-build-horizontally)
- Agent skill packages encode the same rule. "Build one slice through all layers, not one layer across all features", and each slice can be delegated to a subagent so failures stay contained. — [skills.sh, tracer-bullets skill](https://skills.sh/oakoss/agent-skills/tracer-bullets). A note calls this the "single most important shape-of-work rule for agentic coding", attributed to Matt Pocock's PRD-to-issues skill. — [agent-brain note on tracer bullets](https://cussid-huaz.github.io/agent-brain/concepts/ai/tracer-bullets/) (community sources)
- Shape Up applied to AI: only informal blogs and vendor pages, with no authoritative extension of appetite or circuit breaker to agents, per my search. — [example: "Shape Up Summary... How to Run It With AI"](https://blog.buildbetter.ai/shape-up-summary-how-to-run-it-with-ai/) (not read; its title carries a suspicious "2027" date)

### Inferences
**Draft rules for sidecar's time-boxed mode.** T is the deadline, e.g. "done in 1 day". Each rule notes the sources behind it.

- **R0, Clock and budget.** The harness, not the model, keeps time and budget. Every turn, inject elapsed time, remaining time, the next checkpoint and remaining tokens or tool calls, and provide a clock tool. Never ask the model how long things took or will take.
  *Sources:* Budget Tracker; AgentTime (clock tool, timestamps); Garikaparthi (4-7x overestimates).
- **R1, Shape to the appetite.** Treat T as an appetite. Restate the baseline: what the user has without this work. Mark everything not needed by T as "Won't have this time" and record it, so it is not reintroduced.
  *Sources:* Shape Up ch. 3 and 14; DSDM timebox-level priorities.
- **R2, Triage on effort.** A Must is an item without which the delivery would not ship: the cancel test, and no workaround. Must effort is at most about 60% of T. If Musts exceed that, decompose and re-prioritise. If they still exceed it, shrink Must scope with the scope-hammer questions, or tell the user before building that the plan does not fit.
  *Sources:* DSDM/ABC; Shape Up ch. 14.
- **R3, Estimate per item, unpacked, outside view.** Estimate each slice's effort ("how long does X take"), never "what fits in T". Decompose before estimating. Base estimates on the harness's logged actuals for similar slices once they exist.
  *Sources:* Jørgensen & Halkjelsvik 2010; Kruger & Evans 2004; Buehler 1994 Study 4; Flyvbjerg's three steps.
- **R4, One pooled margin.** Hold a single buffer of about 35-40% of T at the end, owned by the harness and not handed out as per-task slack. Once data exist, resize it to the harness's own 80th-percentile ratio of actual to planned time.
  *Sources:* the convergence in section 4; CCPM; Flyvbjerg pp. 13 and 17.
- **R5, Skeleton first.** The first milestone, due by about 15-20% of T, is a walking skeleton:
  - one thin path through every component the plan touches, with everything else stubbed;
  - automatically buildable and checkable end to end, and committed;
  - chosen as core, small and novel, so the scariest unknown is tackled first.

  If the skeleton is not done by its deadline, treat that as the first and strongest cut signal.
  *Sources:* Cockburn; GOOS p. 32; Hunt & Thomas; Shape Up ch. 11 and 13; DSDM investigation share.
- **R6, Thicken in vertical slices.** One use case per slice. Each slice stays well inside the model's reliable task length and ends in a verified, committed, runnable state. Never build one layer across all features, and never batch commits to the end.
  *Sources:* Hunt & Thomas; Shape Up ch. 11; DORA; Anthropic harness; Vega; METR horizon curve.
- **R7, Binary done.** An item is done only when its check passes. Pass flags flip only after verification, and tests are never removed or weakened to pass. Track progress as Musts passing, never "% done".
  *Sources:* Scrum Definition of Done; Brooks; Anthropic harness.
- **R8, Checkpoints and the cut rule.** At 25/50/75% of T, and whenever a slice overruns its estimate or stays uphill past it, compare buffer burned with Musts passing. If behind, scope-hammer in this order:
  1. ~ items
  2. Coulds
  3. Shoulds
  4. shrink Musts (edge cases, pre-existing problems, rare conditions)

  Never cut verification.
  *Sources:* Shape Up ch. 13-14; DSDM; CCPM fever chart; Kuutila.
- **R9, Circuit breaker.** No automatic extension. At T, deliver the last verified state with a list of what was cut and why. Extend only if the user agrees, the remaining work is true must-have, and it is all downhill.
  *Sources:* Shape Up ch. 8 and 14.
- **R10, Extras.** Only after all Musts pass. Pull from the ranked Should and Could list, each item as its own drop-able slice ordered by value and learning. Start no new extra once remaining time falls below the consolidation reserve (the last 10-20% of T), which goes to final verification, clean-up and handoff notes.
  *Sources:* DSDM structured timebox; Shape Up ~ items; Kniberg and Ries for ordering.
- **R11, Stop.** When the Musts pass and no ranked extra fits the remaining time with margin, stop. Do not gold-plate or keep going "because time remains".
  *Sources:* Anthropic, "continuing when they already had sufficient results"; Flyvbjerg, "reserves will be spent"; the Shape Up appetite-as-target critique.
- **R12, Learn.** Log planned versus actual duration and outcome per slice and per kind of task. This builds the reference class for R3 and R4 and the success-versus-length curve for R6.
  *Sources:* Flyvbjerg's three steps; DSDM end-of-timebox review; METR's method.

**Other inferences**
- Agents differ from human teams in ways that change the emphasis:
  - Agents lack time perception, so R0 is needed, where humans would simply look at a clock.
  - Their self-estimates run high rather than low, so they should be ignored, not uplifted.
  - Their characteristic overruns are one-shotting, context exhaustion, premature "done" and arbitrary stopping, not procrastination.
  - So the rules lean on harness-enforced structure (feature list, checks, checkpoints) rather than on asking the agent to be disciplined.
- An agent cannot sense how long "1 day" is, so the harness must define T both in wall-clock time and in token or tool-call budgets. Whether a "day" means a human workday or 24 hours of wall clock changes the absolute figures, not the proportions.

### Gaps
- I found no published work (2024-2026) that formally applies MoSCoW, critical chain buffers, reference-class forecasting, or Shape Up's appetite and circuit breaker to agent harnesses. The rule set above is a synthesis, not a tested design.
- I found no evaluation of deadline-following by agents. The AgentTime authors list duration-following as future work and note that agents struggle with "complete in N minutes" instructions.
- The METR horizon figures are from March 2025, and current horizons are longer. Slice-size thresholds should come from the harness's own measurements.
- The 2026 time-perception results come from a workshop paper and a blog post, and model names and figures differ between the post's summary and its body.
