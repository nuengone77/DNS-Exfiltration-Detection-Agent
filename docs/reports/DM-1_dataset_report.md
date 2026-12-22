<!-- DM-1 report from dns-data-model, verified by the coordinator on 2026-12-07 (repo/data untouched, sha256 spot-checks match, scripts safe). Recommendations accepted by the students on 2026-12-07. -->

# DM-1 report: inspection of GraphTunnel / DNS-Tunnel-Datasets (report only)

The README's total record counts match exactly once duplicates are removed. Three findings change the plan:
1. Every tunnel capture, in every folder, uses one registered domain, so splitting by registered domain cannot work.
2. The dataset contains duplicate captures, and one capture appears in both the "known" and "unknown" folders.
3. About 93% of `normal/` queries have no subdomain, so under contract 7.1 they are not candidates.

## Built
- No project code. Nothing was written inside the repo; `git status` is the same as at session start.
- Throwaway stdlib-only inspection scripts, outside the repo:
  - C:\Users\<USER>\AppData\Local\Temp\claude\s\843882364269\scratchpad\dm1\inspect.py (full pass over all files)
  - C:\Users\<USER>\AppData\Local\Temp\claude\s\843882364269\scratchpad\dm1\aggregate.py (folder totals and duplicate checks)
  - C:\Users\<USER>\AppData\Local\Temp\claude\s\843882364269\scratchpad\dm1\pass2.py (subdomain structure and window stats on de-duplicated captures)
  - inspect_lib.py is a copy of inspect.py, so pass2.py can import it.
- Outputs in the same folder:
  - per-file JSON: `out\summary.json`
  - `agg.txt`, `pass2.txt`
  - `sha.txt` (size and sha256 of all 131 pcaps)

## How to run (re-check)
```
cd C:\Users\<USER>\AppData\Local\Temp\claude\s\843882364269\scratchpad\dm1
python -I inspect.py C:/Coding/DNS-Exfiltration-Detection-Agent/data/raw/DNS-Tunnel-Datasets-main out   (45 s for all 845 MB)
python -I aggregate.py out
python -I pass2.py C:/Coding/DNS-Exfiltration-Detection-Agent/data/raw/DNS-Tunnel-Datasets-main
```

## Tests actually run with output
These are inspection runs, not pytest.

- **Full pass:** exit code 0, 131 pcaps, `real 0m45.291s`.
  - 0 DNS parse errors in every file.
  - 0 SPB blocks or packets without a timestamp.
  - Excerpt of the totals in `agg.txt`:
```
normal   files=68 packets=2012494 Q=1006247 R=1006247 uniqQ=974410 reg2=850881 tcp53=8 upperQ=0
tunnel   files=24 packets=624007  Q=316155  R=307852  uniqQ=210836 reg2=3   tcp53=0 upperQ=90036
unkownTunnel files=17 packets=772780 Q=485066 R=287714 uniqQ=271821 reg2=1 tcp53=0 upperQ=461056
crossEndPoint files=9 packets=212549 Q=106484 R=106065 uniqQ=65959 reg2=2  tcp53=0 upperQ=39893
wildcard files=13 packets=639208  Q=373570  R=259411  uniqQ=125669 reg2=204 tcp53=1068 upperQ=0
```
- **Check against the README after de-duplication** (my own computation):
```
tunnel 375810 unk 454636 cross 132413 ... all3 962859
```
  - The README says 962,859 tunnel records, 2,012,494 normal and 639,208 wildcard. All three match my packet counts exactly.
  - So the README's "records" are packets (queries plus responses), not queries.
- **Duplicate check output (excerpt):**
```
tunnel/dnscat2-cname | combined uniq=19775 parts uniq=19775 inter=19775 | combined Q=19775 parts Q=19775 | same ts range
tunnel/dns2tcp-key ~ unkownTunnel/dns2tcp-key.pcap : inter=31457 (1.000 of A, 1.000 of B)
```

## Dataset facts (all measured from the files)

**Formats and link types**
- 108 files are pcapng (`0a0d0d0a`) and 23 are classic pcap, microsecond (`d4c3b2a1`).
- Link type 1 (Ethernet) everywhere except `crossEndPoint/*`, which is 113 (Linux SLL).
- All IPv4. A few IPv6 queries appear in two normal files.
- DNS is over UDP/53.
- TCP/53 is negligible: 8 packets in normal, 1,068 in wildcard (single-segment only, not reassembled).
- Wildcard also contains ICMP packets (`proto1`, up to 2,310 per file), which are ignored.
- No IP fragments. Every DNS message has qdcount = 1 and opcode 0.

**Files without an extension**
- These are directories of split parts (`<name>/<name>_0000N_<YYYYMMDDhhmmss>.pcap`, pcapng), not another format.
- Where a combined `<name>.pcap` also exists, the parts hold exactly the same queries: identical unique-qname set, query count and first/last timestamp. The files are not byte-identical (pcap vs pcapng).
  - Affected: tunnel/dnscat2-{cname,mx,txt}, tunnel/dnspot, unkownTunnel/tcp-over-dns-{CNAME,TXT}, crossEndPoint/AndIodine-{MX,SRV,TXT}.
  - The loader must use only one of the two, or it double-counts.
- `tunnel/dns2tcp-key/` (3 parts, only in tunnel/) has 34,555 queries and the identical qname set and time range as `unkownTunnel/dns2tcp-key.pcap`.
  - So the same dns2tcp capture is in both the "known" and the "unknown" set.
  - The README lists dns2tcp only as unknown. This must be excluded from tunnel/ or it leaks.

**Counting method**
- QR = 0 is a query and QR = 1 a response. Queries and responses are counted separately.
- Responses were matched to queries by (client ip, client port, txid, qname).
- The loader should use **queries only**.
- Some tools have many unanswered queries, e.g. tcp-over-dns-CNAME: 133,839 queries vs 72,072 responses.

**Per folder, on de-duplicated captures (pass2, queries only)**

| folder | queries | empty sub (approx eTLD+1) | non-ASCII qname | sub_len mean / median / max | qname repeated in same file | src IPs |
|---|---|---|---|---|---|---|
| normal | 1,006,244 | 935,152 (92.9%) | 0 | 0.3 / 0 / 63 | 1.9% | 192.168.68.62 (+1 IPv6) |
| tunnel (minus dns2tcp-key dir) | 190,475 | 0 | 28,414 (14.9%, iodine raw encoding) | 116.1 / 84 / 243 | 5.8% | 192.168.68.62, 192.168.117.128 |
| unkownTunnel | 278,255 | 0 | 0 | 38.8 / 33 / 232 | 2.3% | 192.168.117.128, 192.168.68.62, 113.54.129.232, 192.168.68.114 |
| crossEndPoint | 66,345 | 0 | 15 | 47.2 / 12 / 243 | 0.4% | 172.16.1.15, 192.168.100.2/3 |
| wildcard | 373,036 | 0 | 0 | 60.3 / 54 / 216 | 66.1% (each name asked as A and AAAA, plus repeats) | 113.54.129.232 |

**Query types** (raw counts, before de-duplication)
- normal: A 1,006,150, AAAA 72, HTTPS 23, PTR 2.
- wildcard: AAAA 187,947, A 185,612, HTTPS 11.
- tunnel: A 87,192, CNAME 67,161, MX 61,019, TXT 44,520, type 25/KEY 34,555 (dns2tcp duplicate), SRV 8,866, NULL 6,512, type 65399 6,317 (iodine-private), PTR 12, AAAA 1.
- unkownTunnel: CNAME 267,678, TXT 167,356, KEY 34,555, A 15,477.
- crossEndPoint: MX 30,279, SRV 29,442, TXT 20,336, CNAME 18,776, NULL 7,288, A 363.

**Registered domains** (approximated as the last two labels, or three labels under a 2-letter ccTLD with com/co/net-style SLDs; this is APPROXIMATE, not a PSL)
- normal: 850,881 distinct.
- wildcard: 204 distinct, top: fbcdn.net, facebook.com, gvt1.com, dropbox.com.
- **Every tunnel, unknown-tunnel and crossEndPoint capture uses one tunnel domain, `ggy666.tk`.** Most names end in `.www.ggy666.tk`; ozymandns uses `.sshdns.ggy666.tk`.

**Benign-looking queries inside tunnel captures** (few; drop them)
- tunnel/dnspot: 6 PTR in-addr.arpa (12 counting the duplicate part files).
- tunnel/iodine-cname: 2 `ntp.org`.
- crossEndPoint: 363 A queries for `android.com`, spread over all AndIodine files.
- DNS-shell's 6 TXT queries are to ggy666.tk.
- No other domains appear.

**Timestamps and sources**
- Every packet has a timestamp (pcapng EPB microsecond resolution or pcap microsecond).
- Each file has 1 source IP, 2 at most.
- Capture dates per class do not overlap:
  - normal: Aug 5–6, 2023
  - tunnel and unknown: Sep 3–9, 2023
  - crossEndPoint: Sep 21, 2023
  - wildcard: Oct 11, 2023
- Normal file time ranges overlap each other: normal_00000 spans 1691219011–1691229296, but normal_00001 starts at 1691220452. Files are not in strict time order.
- Traffic goes from client to the local resolver or directly to one authoritative IP (iodine, dnspot, dns2tcp, ozymandns query 198.46.158.57 directly). No root or TLD legs were seen, so this looks like a client-side view [ตรวจสอบ against the paper].

**Letter case**
- Normal and wildcard have 0 queries with uppercase letters.
- Tunnel tools use mixed case heavily (dns2tcp and tcp-over-dns almost 100%).
- Contract 7.1 lowercases names, which removes this cue.

**Example qnames** (long ones truncated)
- normal: `254news.co.ke`, `atmospherica.ru`, `domain.lan`, `www.angstrem-mebel.ru`, `fonts.googleapis.com`, `static-cdn.52yuwan.com`
- tunnel: `361578368.www.ggy666.tk` (DNS-shell); `5a63032e6800000000266…ed25dff97…` (dnscat2); `pun2dhbf35qwz6vjufff4p4yx347…` (dnspot); `lag0cfpnicfjrrxduy4d3behzkld3rci.www.ggy666.tk` (iodine); `dMAAAAAAABA5P77UAAAA…` (tuns)
- unkownTunnel: `www.180.04953bdf.6653aeba.www.ggy666.tk` (CobaltStrike); `I5WFgAABADU5MDJF….=auth.www.ggy666.tk` (dns2tcp); `0-55166.id-64840.down.sshdns.ggy666.tk` (ozymandns); `post.37b2f136a3d7….` (tcp-over-dns)
- crossEndPoint: `paecvtqi.www.ggy666.tk`, `laayrwlzyj4dalzfs340iq4lrcew5hfy.www.ggy666.tk`
- wildcard: `26lbv879yllu78z4witc35mzpnh.r3.sn-cvh76ner.c.2mdn.net`, `eoc2xmfjtnl.herotest.3.fe.baidu.com`, `wzno8cizbrzfe2qjyq2w4xtjnx5ahajk4y.akamai-test-origin.takeawaypay.azurefd.net`

**License**
- There is no LICENSE file. The README's "Licensed" section only asks users to cite. Its sentence: "If you want to use this dataset or refer to our paper, please cite the dataset and our paper."
- It references the GraphTunnel paper (IEEE document 10636232) and the GitHub repo `ggyggy666/DNS-Tunnel-Datasets`.
- No redistribution terms are given, so treat it as use-with-citation only and do not redistribute.
- README.md sha256: c1e811c3f8ea2d740403eb89fdaffabe62780d36c406995179bc6cf37a9f1ea9

**Per-file list (path, bytes, sha256)**
- Format: pcapng for `normal/*`, `wildcard/*` and every `<dir>/<part>` file, plus `unkownTunnel/cobalstrike.pcap`. Classic pcap for all other top-level `.pcap` files. Link type 113 for `crossEndPoint/*`, 1 for the rest.
- Per-file query/response, unique-qname, qtype, IP and timestamp counts are in `agg.txt` and `out\summary.json` (scratchpad paths above).
```
crossEndPoint/AndIodine-CNAME.pcap 9013176 16eb82dc0e666df40d9a3abb5ae89e01fd9eec0a1c4242adb0fb44030635313a
crossEndPoint/AndIodine-MX.pcap 19218292 13faf3b4d2aea2e81f75fa9d4e2f0ae40bba44da9f6dc319bc4e5372ee557fb7
crossEndPoint/AndIodine-MX/AndIodine-MX_00000_20230921190552.pcap 19571424 f8e15fc566dca1069062b4d72432698d07cff979b3fe0c26c2b27f4c07cc7663
crossEndPoint/AndIodine-MX/AndIodine-MX_00001_20230921200640.pcap 169128 ceedc24e0ee1f481895ed08b9def8e883db3860ca6e004dbf623468fab9b7bed
crossEndPoint/AndIodine-NULL.pcap 9714805 270951d60c314727e86b19b1c16131ed437dd71e9df3b4eeaadb5b1990b75bae
crossEndPoint/AndIodine-SRV.pcap 18899944 763818149a2441b1ce82d81b8b59dd89584dfbf0428c2ad9b967fb8ade648b05
crossEndPoint/AndIodine-SRV/AndIodine-SRV_00000_20230921180206.pcap 19409452 22a6ee5d33599c621056a2d8ce1c2146b090739cc711f93e4796c93802d15ff9
crossEndPoint/AndIodine-TXT.pcap 10581628 23f61af6db203d26c74c27ce2ccb816ab9dff870b7fc12aa6d6e162be4b78bb6
crossEndPoint/AndIodine-TXT/AndIodine-TXT_00000_20230921154041.pcap 10934900 9ef58ae70cceb3c8ef81dd3f7dd9e1aae60a8688b449cd517aa1b1961a77a090
normal/normal/normal_00000_20230805150331.pcap 3635504 3a383980f3b83e0c9832ddb45b90ed3664867fd12df701df0375fdae08c9cef4
normal/normal/normal_00001_20230805152732.pcap 3631748 9e2d387cce2ae60d4201b7dedbd1700b68bcb7d0b7901a751fb51ecb4b898ba3
normal/normal/normal_00002_20230805155315.pcap 3657028 026319857a75d817e23223d27252b0397a360e5ee25b8e0f5da38bf8c8ae90bc
normal/normal/normal_00003_20230805162300.pcap 3628064 988bb15ec3d08a0764e1d34a54131a2d3a4d3abb0a5da3d0dbfcd127cf7bc49b
normal/normal/normal_00004_20230805165638.pcap 3594424 00db8e1c8540be6aab64fa8e2dc1ce261cb34e7c9e6f66fb251fe619aa8cf197
normal/normal/normal_00005_20230805173251.pcap 3638376 933e7d6bd103ba539aab64d095abd6a1248cd26eadc1c0482d63df7324ff8103
normal/normal/normal_00006_20230805193455.pcap 3650588 7fafa41058a3451503d105ae180810aafa84bace5388dac24fb17040bae7828d
normal/normal/normal_00007_20230805194417.pcap 3653908 a567ef2bcda9c07da0fb3e58aee47992073d3354a624c15f6691aae605301be6
normal/normal/normal_00008_20230805195347.pcap 3662720 2ca554233f04e46047f674e234157b223738dff4cc8eae20324ffc0855f20fa5
normal/normal/normal_00009_20230805200318.pcap 3638808 8d9aeb9cd386af8ad9c8cb1cae86513b188abe92b482106215e36643d5f7aa60
normal/normal/normal_00010_20230805201245.pcap 3637160 d9c63ae8e587cd2514b8a602637179a99be825e5f04f773ad603f9f24d7409b2
normal/normal/normal_00011_20230805202204.pcap 3668820 6a734929255849686102b2e0607a9d748aa8f0b5d2f4d63ed1c9ef30e3f996f5
normal/normal/normal_00012_20230805204207.pcap 3623360 54ab6a3354b9b7449e610447ce3489f4d200f78c88e1701157838a310ba8228d
normal/normal/normal_00013_20230805204920.pcap 3604760 3c93847a9f5632c9f6bcc4b8a152781ff818b30169da0ea317eb2047f15f434f
normal/normal/normal_00014_20230805205702.pcap 3613004 5fea8eab36d9cd65d1db2de4f0b4a9e45ac2902b55ca3cf01ea0f7703be2ffcf
normal/normal/normal_00015_20230805210440.pcap 3612400 aa88ba6f5e68b16f79328f0831a0a0ea1439232691c20a3b7872ad6d69f789b7
normal/normal/normal_00016_20230805211220.pcap 3622152 618f08914cc5dfdb1f8113fbef852ccb5768b3a3cff8b4c33b311fd818cd98de
normal/normal/normal_00017_20230805211952.pcap 3614980 4513b7078a45635ddc168df3f501e2fbb3da394bddd50ec65aecc9373ce2f56d
normal/normal/normal_00018_20230805212730.pcap 3636868 f17d4cc196e725dab75b06f4059b86e108466da4cf6861d66ab838423b3d95d0
normal/normal/normal_00019_20230805214304.pcap 3630936 802328621dd3458580466319200bad20a65ee9d5964fa141114aefea8bec2183
normal/normal/normal_00020_20230805215042.pcap 3649732 6c8170ea7fe3f955abc2e697155bf06bb2d64e4ce01ae174d92b6fe5f435ceab
normal/normal/normal_00021_20230805215807.pcap 3607980 db0ca730ba69f8f652605d9987287acb0d482c00458752a7a71ff47cf6a8be33
normal/normal/normal_00022_20230805220555.pcap 3618440 132dba031de3430642488e7ce9b3be646139009e7a68d764501d920295c55e67
normal/normal/normal_00023_20230805221350.pcap 3636140 1192215a490bd808bf1612f4c9f478ef758aa48d07551f1fe5cf6e121339f0ec
normal/normal/normal_00024_20230805222144.pcap 3623888 ee4857e441da5d4dd8331706fc44ef07a6749182dfe3aa558a39de1c5a9a627a
normal/normal/normal_00025_20230805222942.pcap 3643340 c0ceb5dab1d40620ef9223b8395175848b3694fea559e9d17a7d149aa46b48ef
normal/normal/normal_00026_20230806094925.pcap 3618004 851b523aa8fd200f6ea390cf19e8a2643ca7a9eba18920844f8b6ac01ac6346a
normal/normal/normal_00027_20230806095642.pcap 3614396 ac33d62d6d2aea969f36bf7bac290ae17caf396f0e507a88d244c94a87d45c5b
normal/normal/normal_00028_20230806100400.pcap 3609152 9d5f94ac927a41598ebdcf4fd935235854b74b5f175c09acc707a985707da2e6
normal/normal/normal_00029_20230806101125.pcap 3599972 bfa82d3775d95a2365b5b65e7c7c347e107a0740591b7c0c0fdbd19e4d168b6b
normal/normal/normal_00030_20230806101852.pcap 3603832 0fd94814d1d04c4962d803d918b3edf7ef5d5b67b770eb5ad79f993383a7e7d0
normal/normal/normal_00031_20230806102617.pcap 3614612 3a0c1f7a865468ad62ab1e4d6626163de883a9312cf39c718d339951d130047a
normal/normal/normal_00032_20230806103352.pcap 3649776 b0b0eabc1df46a99eda30fb7cf7d2ffbcf646d3b9263a6e6c9c0c3f7454f7f5b
normal/normal/normal_00033_20230806104653.pcap 3628260 8d0465960bf5439d3290194aca52b132a9722de31ad20e30bd8a149ddc649d1b
normal/normal/normal_00034_20230806105420.pcap 3613076 b2d04de93359fbf966e03209f30c40ff16158d6421c9b23114f5dfb65f1e31f6
normal/normal/normal_00035_20230806110151.pcap 3608836 85da620413ef0a2f45e139eeb88cdec5e6b52920edcebeca4ac58eb1e11c3ce5
normal/normal/normal_00036_20230806110924.pcap 3634448 96ab8b1f5e7490c7461dceaa4219c51dc0c3e40d54c259133cf1160bdbaa4739
normal/normal/normal_00037_20230806111651.pcap 3617084 697819ded4bee36dab47d0aafc3b2bc1928a2aafc85919e91d6d0d10895ca002
normal/normal/normal_00038_20230806112421.pcap 3638184 c181aecc2c46f125247ec7d85d19468bca74a61e71ee16a5b5392ac56864e67e
normal/normal/normal_00039_20230806113145.pcap 3660284 2a8cd151ca4682630a334c3aa476b5db189d6f766e7f36c746065e0833be1479
normal/normal/normal_00040_20230806114153.pcap 3685128 9b4e42f429d8964fb3c1385182b9b1265ba5067bcf7fb53f2da5027f9e5f8874
normal/normal/normal_00041_20230806114902.pcap 3619356 db614a1811c56a94a2f347489a013dd601f6f949240282a64bab8946ccc27fe3
normal/normal/normal_00042_20230806115543.pcap 3677980 35057d72d19b1c468e151c25be2ad3238380708f62c4ddb31a86d78f1a6ba09c
normal/normal/normal_00043_20230806120251.pcap 3690620 b2e30f43ceb1cf4a677aee103273bf333ba1415af288e9725644874423530def
normal/normal/normal_00044_20230806121012.pcap 3656380 8e5c077d01d8d136a95bc7534a18610e510635d3be54537d71c974ef30cf46ef
normal/normal/normal_00045_20230806121741.pcap 3641560 b9e12b9bf5b4ac85b56b5e10987028e4801103351af73f51e5edd16789a3cfe3
normal/normal/normal_00046_20230806122528.pcap 3634272 c294f94d3397e3098c74cd10db86a4fe4654680ed361193b683ccb06ebfaf49b
normal/normal/normal_00047_20230806123846.pcap 3620800 fb19ed0a76638cebc1339a3fb70cc1150ea692222648d613d4217f439ed6d563
normal/normal/normal_00048_20230806124619.pcap 3639984 342476c7269316262af4e58670bf2bdde3765d536cecae837de4a64e02a5e167
normal/normal/normal_00049_20230806125329.pcap 3669208 ee37c7d68a583b6dfd01d4acfa561d8b33f7e2b625b2825289862a468317e6ce
normal/normal/normal_00050_20230806130025.pcap 3667932 cacc896bb4588ede64a8f22a7791f6e22f9daa1984b621cce4c02b97fe32d7a4
normal/normal/normal_00051_20230806130724.pcap 3631548 1b1215569756f25ff104f8e1a1ebe0d358bec9afb578b5b50d17994c543474c5
normal/normal/normal_00052_20230806131440.pcap 3622684 1889253d3808da34c317c80c0fece8d0c04f5d3164e899b0d010b44bc625d0b3
normal/normal/normal_00053_20230806132202.pcap 3653648 f3753dafe8bc01971d1fc132b54f5d6c4d9d3fb8f3cfff1a056630fede0326be
normal/normal/normal_00054_20230806133254.pcap 3637756 edf7a98879f1441b9eeb3e546b73c064f0fe8e9c0109f2c8e6ce7d357fcb4362
normal/normal/normal_00055_20230806134019.pcap 3652380 7c3f61bd18bb23a86845f37de16a44bdbc8732bb3ad21c5b5470e6f3f99466a9
normal/normal/normal_00056_20230806134743.pcap 3660204 9c41d55e2b407e6087ce62c6bc6a4a665238c2833c7fcdada16fd81b8e76f217
normal/normal/normal_00057_20230806135504.pcap 3644184 2e2bcdadc1a21879d4323f6cbc2ef96a1d8908e4d188ea1251a16b60bc774882
normal/normal/normal_00058_20230806140330.pcap 3641300 06be9224e5f71b196f3eba236a1f30086d429ddb8c7a949aaac34a8abc35f800
normal/normal/normal_00059_20230806141220.pcap 3624048 17c28d07134833121970462e2b8eb4580f922c3e67d0aa848bd08c02b6ece545
normal/normal/normal_00060_20230806142107.pcap 3633216 b61775dabf9401bff669e8e3c675b2ecb5b51a2c28ecf04532511742230103dd
normal/normal/normal_00061_20230806143445.pcap 3632640 5048f8810f7690ac4809b83af44750cbca0a21f6ed11f4b730c7a0f219b5a16a
normal/normal/normal_00062_20230806144212.pcap 3599216 7011d49c9344905f06db115292be1c94a55cbc1fdaaa0bb74d7334a3147c012a
normal/normal/normal_00063_20230806144951.pcap 3617316 64abea044c6dac3ba68b500f0df20c43604f75a047dd774e5843b281cb6b606b
normal/normal/normal_00064_20230806145733.pcap 3617556 d53a5c8cd6526a277a65521104196b8687d186b2d28528d8c9af3ea6e578d4a7
normal/normal/normal_00065_20230806150519.pcap 3597976 9ccede8ee1a56223519b835e0ec32c2a0adfac7a3d04e753da5cfd7a50639fd0
normal/normal/normal_00066_20230806151305.pcap 3616572 8ddef7698a2031aeee711d4b8953f0936474793a775091663b6d7ea850b9346e
normal/normal/normal_00067_20230806152800.pcap 293812 521a179b542661f646d534cb5676fe08b13ca008209738e9b5c6741587ba7b12
tunnel/DNS-shell.pcap 6925359 add639e0229b0b2989df8d96b17fa9d3d59fad05236f154c88bc1bdf80bee89c
tunnel/dns2tcp-key/dns2tcp-key_00000_20230905071738.pcap 8891900 945991267502641f31b15c3f2c57eaf673cbeda4fbc70b237ea7a659aca8b57b
tunnel/dns2tcp-key/dns2tcp-key_00001_20230905084724.pcap 9228360 0e71dd9eec45cdddccbbec534c479b61238933f1aeb92cbd3174f9188f81d63d
tunnel/dns2tcp-key/dns2tcp-key_00002_20230905100101.pcap 1547516 44dc2a90412315df9448e95d07363bc06954e797858d668ab21bb7d2680f7822
tunnel/dnscat2-cname.pcap 11118722 48fa6722f809711879e71caac81969a824608ed2e4f32f7c0f383ea6293913b9
tunnel/dnscat2-cname/dnscat2-cname_00000_20230903155637.pcap 9206904 1d2c65e6b6e866628b253bcc68df61c83e9f207c08d8a08aba5b3124feb653dd
tunnel/dnscat2-cname/dnscat2-cname_00001_20230903170247.pcap 2632412 9a5070fc8d42452862df26b37635751db53a63206667b31b9d8b19759fac9be7
tunnel/dnscat2-mx.pcap 13012503 e035355338ff4e432ce7c15d39947bd3e254c20f01b90e1272b4f645b0201be2
tunnel/dnscat2-mx/dnscat2-mx_00000_20230903185519.pcap 9281240 106419b3ca34c0105d305895236338ba5535ee433b8c71bb97b24cec49606209
tunnel/dnscat2-mx/dnscat2-mx_00001_20230903195756.pcap 4607900 e31c971dd8d7744a0f6341512fd2f16657e449fbb157fc336b5a389a49ac636a
tunnel/dnscat2-txt.pcap 10940311 08a9ca1c40c783b25f91f675fc9f91aa7e8197e17728377a9b681f01940060fe
tunnel/dnscat2-txt/dnscat2-txt_00000_20230903173121.pcap 9244772 320f61c8b1b110422bfa9a74d31f357b543ab9fbbdbce92317c50578c7baf36a
tunnel/dnscat2-txt/dnscat2-txt_00001_20230903183304.pcap 2350828 88152b08f5423facbf7779879ddd9919cb4099ad9961d3ea1a7081afe6ac9e54
tunnel/dnspot.pcap 20866702 e92e6811d6a13221d049f198b3d83c0ce82869491490c21aae22d4722e0ece93
tunnel/dnspot/dnspot_00000_20230909155901.pcap 12290392 f316967f897e73db397fd49d25489bff7c2853ae88df469ce0a7b4b102854557
tunnel/dnspot/dnspot_00001_20230909170527.pcap 9509716 25427550467aec673b8b2403f5fa751967e30ab9ac9742086f5c84d86b92ace8
tunnel/iodine-NULL.pcap 8750655 50c352c30a8cfce4e3047c6b8138fdbe06faaac97689187c08190e316ebe33bd
tunnel/iodine-a.pcap 5606711 a85b64ab117f3db4a3dcac00e4bd8e894df346b2bbf9d8d6fbb756a14b373a05
tunnel/iodine-cname.pcap 4049012 a39b0c9aaa3efe717dff67dec07242d17fcc1890ce90163c61a5a1ea0c93a532
tunnel/iodine-mx.pcap 8355690 f27448f62b089e94419cf7b8aaf6b90d38ef15728b3f945980b9e67e9c9d6434
tunnel/iodine-private.pcap 8821164 696ab734f62de481d2e52eff072208b2dc2e8e8d07da602adfc9529b22e2087f
tunnel/iodine-srv.pcap 8406811 f83c6cb5d98dfb75cee8035a3ab66647281fc5a1fa19270d6514e588b89cdf1c
tunnel/iodine-txt.pcap 8968962 f0efdb2aa9a6c50821c736436414b16c79aad5d06c00b54c679090e5b1338aba
tunnel/tuns.pcap 6142759 b7759779454b118af17bfdad619ef49e8ed48e2f8a1123a51d5e2c1938f682aa
unkownTunnel/cobalstrike.pcap 8667296 c6dd513f84afeffcb142574dbf5706f5142796a28888fb06fa0b90211f98ce69
unkownTunnel/dns2tcp-key.pcap 18579804 d330cde0bc904ccca4e86d8dace27b9dae6210660267a38c6689224a4c204879
unkownTunnel/dns2tcp-txt.pcap 7218404 420c00db4cac1e5cd29cd4e2e8a8ade7c47e58884343a5eb03e1c4f50585fc18
unkownTunnel/ozymandns.pcap 4181762 a53b1fcb44dc73f9281e3a7d9aa07c742972fa04facf603964b5230e50e82043
unkownTunnel/tcp-over-dns-CNAME.pcap 39882354 f84b011b5dbd1b98766d9f6e492291ac9fbb707dbcc0b14452d3cae07ccd9f28
unkownTunnel/tcp-over-dns-CNAME/tcp-over-dns-CNAME_00000_20230904131341.pcap 6373244 2df54e0dfd94ff627b60c68ff906652653a737f5ec3ccddd7ea9205c799d2cac
unkownTunnel/tcp-over-dns-CNAME/tcp-over-dns-CNAME_00001_20230904134849.pcap 6357772 c0bba7eba63b67ed52db307dfd3f9d06a79bb1085803cd8f3984d8f04b107ce6
unkownTunnel/tcp-over-dns-CNAME/tcp-over-dns-CNAME_00002_20230904142315.pcap 6358792 be42bc05be97138822606a663bd4379b2ff562aad804e52aba81bd8bcd2050d8
unkownTunnel/tcp-over-dns-CNAME/tcp-over-dns-CNAME_00003_20230904145742.pcap 6370864 d1f445e99a8ab29bf3366cd3c1ebd0b73e963fc8bf57131b6ee286930f08a8f9
unkownTunnel/tcp-over-dns-CNAME/tcp-over-dns-CNAME_00004_20230904153208.pcap 6373968 d4cdc16e68d783aeedfdb99b29cd61404d6168529c77280150d3756282d6c417
unkownTunnel/tcp-over-dns-CNAME/tcp-over-dns-CNAME_00005_20230904160642.pcap 6366760 d3d5f76519cac66d78c724b7e2dc5af4eaee4dc5774fc0a28f6be1c730eafdec
unkownTunnel/tcp-over-dns-CNAME/tcp-over-dns-CNAME_00006_20230904164115.pcap 5181552 1955a28ac4bebb999094f0a6e52a2757fffb79b3b89a6e38569ad2c96334fd7f
unkownTunnel/tcp-over-dns-TXT.pcap 21986744 2260cc231e3a87d6de011ec3642941271e3fa79197d7e2e02b540deebc8da248
unkownTunnel/tcp-over-dns-TXT/tcp-over-dns-TXT_00000_20230904110014.pcap 6422196 a4af054e314db42d21a73bd66bf02584fdf4f2533b2210de24d36fcbd0ad3191
unkownTunnel/tcp-over-dns-TXT/tcp-over-dns-TXT_00001_20230904113545.pcap 6429612 4f8043fff3f5c070d2a34d972c0bf91ebe0bcb445247ad2630696584897ae42f
unkownTunnel/tcp-over-dns-TXT/tcp-over-dns-TXT_00002_20230904121104.pcap 6380756 2613a79fa6f6f4fb202a3e0d059117d7cf2143378daf2763efe3f42a31e15cfc
unkownTunnel/tcp-over-dns-TXT/tcp-over-dns-TXT_00003_20230904124537.pcap 4725152 874891d78d96056da5d189b03c087f97a176ade673c08c9c578f42b1995e6b15
wildcard/wildcard_00000_20231011215521.pcap 12350184 96e3e01a5f1966a39ce4a90de4ce3da5a437773e1580ac3eaa6ce0754e56a0c9
wildcard/wildcard_00001_20231011215715.pcap 14033392 cc09545154d85541cb00ea6da11232f50e8ba93d1dd9d3327904711c152c72ea
wildcard/wildcard_00002_20231011220330.pcap 14687144 56261c5c2da78135c5bba43c42253624ab95df0ad1c261fa584e93a20bd3b738
wildcard/wildcard_00003_20231011220812.pcap 13265984 c7d72530518cf8e288da2d218a65539925318b8076069e9fb6c8a916f27da3b7
wildcard/wildcard_00004_20231011221109.pcap 10666508 beb1abfc44b84e24c94d41d8effe2102138da5b66837b24210fd0ff074e791cc
wildcard/wildcard_00005_20231011221350.pcap 10780384 fb17b32cf06b31c7366fa029361d01e21db113515127366ed2cfd40fa6adb868
wildcard/wildcard_00006_20231011221701.pcap 10570344 a6a609561232c675bb129b053d1a6f1b9b37ff7d1606fb201a3c9308e21da7dd
wildcard/wildcard_00007_20231011221737.pcap 11312096 d92720bf3c08f58473f5667e8ad0ddfdacbd25f15fb350617854b6cd34da4ba8
wildcard/wildcard_00008_20231011222232.pcap 12293756 4b55301c9b4beaa791796b3cd1da4919214306433b295bdbde0fd781d24c6080
wildcard/wildcard_00009_20231011222825.pcap 11627296 17671154881235690a88b10f7b265f43c9f7d4b4f566f143f8bae676ec4a209c
wildcard/wildcard_00010_20231011222958.pcap 12245948 32785c21296adeeb045090d6bd9c29025676c7a1e2c45508d73ae89020cd716d
wildcard/wildcard_00011_20231011223332.pcap 11791408 818d0e0dd562cea85620cdc3e66ed2703e5604434b4b9b12585c80fe83fc36fd
wildcard/wildcard_00012_20231011223819.pcap 9887960 59e2d5e2e7e8c30b21b9fb22bad89958b8def1f48ce0b7300d4ba704d04a198a
```

## Proposals (need human decisions)

**(a) Label mapping.** Use queries (QR = 0) only. Read each capture once: either the combined `.pcap` or its split directory, not both.
- **Label 1 = DNS tunnel:**
  - tunnel/ except `tunnel/dns2tcp-key/`, which must be excluded as a duplicate of unknown data.
  - unkownTunnel/ and crossEndPoint/ (robustness only, see (c)).
  - Drop the in-tunnel queries whose registered domain is not ggy666.tk: in-addr.arpa, ntp.org, android.com. Drop them rather than relabel them.
- **Label 0:** normal/, plus wildcard/ (robustness only).
- **Drop:**
  - rows with empty `sub` (contract 7.1.4); that removes 92.9% of normal.
  - exact duplicate qnames within a split, after normalization.
- Wording: these are tunnel/C2/shell tools, not file-exfiltration traffic. The thesis must say the label means "DNS tunnel".

**(b) Grouping key**
- **WARNING:** all attack traffic (all tools, all folders) uses the single domain ggy666.tk. Registered-domain grouping would put every attack into one split.
- Proposal: group positives by tool family: dnscat2, dnspot, iodine, DNS-shell, tuns. Group negatives (normal) by registered domain (PSL from `common/domain.py`).
- Train/validation: grouped CV over tunnel/ families (leave-one-family-out, 5 folds) together with normal domain groups. Select hyperparameters and thresholds from this.
- Splitting by record type within a tool (iodine-txt vs iodine-mx) leaks the tool's encoding. Report it only as an optimistic reference.
- Ratios for normal are undecided. A suggestion is 70/15/15 by registered-domain group. The humans decide (DECISIONS section 21 is blank).

**(c) Folder roles**
- train/val: tunnel/ (minus dns2tcp-key/) and normal/ (train and val domain groups).
- dataset test, used once: the normal test domain groups, plus unkownTunnel/ as unseen tools. Optionally also one held-out tunnel/ family, decided before training.
- robustness only, after freezing: crossEndPoint/ (AndIodine on Android, still iodine-like) and wildcard/ (FPR on hard benign names).
- This matches the README's stated roles, except for the dns2tcp duplicate inside tunnel/.

**(d) Window features (M2)**
- Technically possible: every packet has a timestamp and a source IP.
- Not recommended for the main result:
  - each capture has one host;
  - classes were captured on different days with different hosts and resolvers;
  - normal is a crawler asking each domain about once (mean 1.1 queries per 60 s window per (file, src, domain), versus 150–350 for tunnels).
  - Window features would mostly encode the collection setup.
- Recommendation: M1 only. M2 at most as a clearly caveated experiment, or evaluated on lab data.

**(e) Mapping to contract 7.2.** The dataset has no columns. The only model input is the DNS question QNAME of query packets, normalized per contract 7.1. Feature by feature:

| # | feature | source | status |
|---|---|---|---|
| 1 | sub_len | qname → sub | reproducible |
| 2 | sub_num_labels | sub | reproducible |
| 3 | max_label_len | sub | reproducible |
| 4 | mean_label_len | sub | reproducible |
| 5 | sub_entropy | sub | reproducible |
| 6 | digit_ratio | sub | reproducible |
| 7 | alpha_ratio | sub | reproducible |
| 8 | other_ratio | sub | reproducible |
| 9 | hex_ratio | sub | reproducible |
| 10 | vowel_ratio | sub | reproducible |
| 11 | longest_digit_run | sub | reproducible |
| 12 | longest_consonant_run | sub | reproducible |
| 13 | unique_char_ratio | sub | reproducible |
| 14 | charset_hex | sub | reproducible |
| 15 | charset_base32 | sub | reproducible |
| 16 | charset_b64url | sub | reproducible; mixed case is lost after lowercasing (affects nearly all of unkownTunnel and about 28% of tunnel queries) |

Caveats for the whole table:
- 14.9% of tunnel/ queries (iodine) contain bytes outside printable ASCII. Contract 7.1 does not define how to handle them, and what Sysmon shows for such names is [ตรวจสอบ].
- `sub` depends on the public suffix list (owned by `common/domain.py`).
- qtype, rcode, TTL, sizes and IPs are present in the files but forbidden as inputs; the loader must not carry them into feature tables.
- Learning risk: tunnel subdomains almost always end in the label `www` (`.www.ggy666.tk`), and normal subdomains are mostly just `www`. The model may learn tool-setup artifacts. This has to be checked in DM-4.

**(f) PCAP parsing approach for the DM-2 loader.**
- **Stdlib struct parser in `ml/`** (recommended):
  - about 200 lines;
  - already handles pcap, pcapng, Ethernet, SLL, VLAN and IPv4/IPv6;
  - 0 DNS parse errors on all 131 files; totals match the README exactly; 45 s for all files;
  - no new dependency; students can read every line;
  - cost: we maintain it, there is no TCP reassembly (unneeded, 1,076 TCP/53 packets in total), and it needs tests on small fixtures.
- **dpkt:** light and fast. pcapng support and version still [ตรวจสอบ]. Needs approval.
- **scapy:** heavy and slow at this scale (several million packets). GPL. Needs approval.
- **pyshark/tshark:** needs an external Wireshark install and is slowest. Not recommended.

## Assumptions
- The README's "records" means packets. This rests on the exact count match.
- The approximate eTLD+1 is the last 2 labels, or 3 under a ccTLD with com/co/net-style SLDs. It is not a PSL, so the empty-sub percentages are approximate.
- Byte-level qnames were decoded as latin-1 for counting.
- Duplicates were detected via 8-byte blake2b digests of lowercased qnames, plus matching counts and time ranges. Byte-identical packet comparison was not done.

## Not verified
- Whether ggy666.tk is the only tunnel domain under a real PSL (it is under my approximation).
- Whether the captures really are client-side only.
- Why normal file time ranges overlap.
- What Windows/Sysmon would show for iodine non-ASCII names.
- dpkt and scapy capabilities and licenses.
- The paper's own description of the splits (IEEE 10636232 was not read).
- TCP/53 content (single-segment parsing only).

## Contract change requests
None written: the coordinator told me not to write inside the repo. Proposed for the coordinator to file:
1. **Contract 7.1:** define handling of non-ASCII or non-printable bytes in qnames, for example escape them or count them as "other".
2. **Contract 7.2 / spec note:** state that the dataset's tunnel traffic uses one domain, so grouping must be by tool family, not registered domain. Also update the `split.group_key` example in section 8.
3. **DECISIONS (plan_latest section 21):** grouping key, split ratios, M1-only, and the folder roles above.

## What the humans must check themselves
1. Confirm that `tunnel/dns2tcp-key/` duplicates `unkownTunnel/dns2tcp-key.pcap`, e.g. open both in Wireshark and compare the first and last query and the count (34,555).
2. Spot-check a few normal files: about 93% of queries are bare domains (`atmospherica.ru`), so the benign training class with a subdomain is only about 71k queries, mostly `www.`. Decide whether that is acceptable, or whether a benign source with realistic subdomains is needed. Wildcard is the only rich benign set but is reserved for robustness.
3. Decide the grouping, ratios, M1/M2 and parser (stdlib vs dpkt) before DM-2.
4. Approve the license wording: cite the dataset and the GraphTunnel paper (IEEE 10636232); no redistribution of raw data.
5. Confirm that `data/` stays gitignored (`.gitignore` has `data/*` with `!data/.gitkeep`).
