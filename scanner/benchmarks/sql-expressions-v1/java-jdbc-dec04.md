# Java JDBC review

Three developer-visible Apache production patches were selected before implementing the parser changes. The selection fixes a complete source file, checksum and query site on each side of each patch. A match requires CWE-89 on that exact file and line. The CLI ran with its default medium severity threshold and AI review disabled. A structural warning identifies a query construction for review. The caller determines whether the value is externally controllable. [Selection](java-product-replay.json) · [Machine-readable results](java-jdbc-results.json)

| Product | Original site | Repaired site |
| --- | --- | --- |
| Gravitino | New warning at line 115. Two string parameters enter the private SQL text block through consumed format slots. | Clear at 117. The analyzer cannot prove the value returned by the escaping helper. |
| Velocity | Warning at 418 in both versions. | Warning at 412 in both versions. The patch binds the template name, while the column list still enters the query text. The warning alone does not establish caller control of column names. |
| OFBiz | Miss at 225 in both versions. | Clear at 225. Construction goes through the entity condition helper. |

The parser recognizes sequential string placeholders in a literal or a locally resolved literal template. Escaped percent signs and newlines consume no argument. Unmodeled conversions, ambiguous local writes, custom receivers and unknown transformations stop this proof. A typed servlet read can pass through a matching non-null guard, local assignments and JDK URL decoding to a typed JDBC call.

| OWASP Java SQL candidates | TP | FP | FN | TN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Previous | 24 | 12 | 248 | 220 | 66.67% | 8.82% |
| Current | 25 | 12 | 247 | 220 | 67.57% | 9.19% |

Across all 2,740 Java labels, only BenchmarkTest00008 changed outcome. Its advisory now traces a guarded servlet header to the query passed to JDBC. Blocking decisions were stable. The evaluator scored 2,614 Java labels and excluded 126. All 1,230 Python case outcomes matched the preceding full-corpus run. The single Java scan timings were 186 and 192 seconds while other local checks were running. A controlled speed comparison remains open.

## Reproduction

Build and install the scanner wheel from each revision in a separate environment. Prepare the Java corpus using the pinned archive and selection instructions in the [Java benchmark procedure](../beta-quality-v1/README.md). Run the following with each installed CLI.

```sh
aegify benchmark-owasp /tmp/owasp-java --language java \
  --expected-results /tmp/owasp-java/expectedresults-1.2.csv -o java.json
```

For each product in the selection manifest, fetch its source file from the specified GitHub repository at each immutable revision. Verify each SHA-256. Place the three original files in one directory and the repaired files in another. Run the command below on each directory. Require a completed scan, three analyzed files and no analysis gaps. Filter findings on CWE 89, the selected filename and exact line_start. Compare the original warnings and repaired warnings separately.

```sh
aegify scan /tmp/java-products/original --no-llm -o json -f original.json
aegify scan /tmp/java-products/fixed --no-llm -o json -f fixed.json
```
