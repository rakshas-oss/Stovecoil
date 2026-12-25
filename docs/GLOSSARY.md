# Stovecoil plain-language glossary

Stovecoil collects and organizes security observations for human review. Finding a published issue is not the same as proving a particular system is affected, and it never authorizes a live assessment.

Use this page as a reading companion to the technical documentation. Abbreviations are expanded where their names are established. Project-specific wire labels and product names are described by purpose rather than given invented expansions. Terms describe concepts, not a promise that every feature is available or qualified on your machine. Build flags, API names, filenames and protocol identifiers must keep their exact spelling.

## Vulnerability and safety vocabulary

| Term | Full name or meaning | In plain language |
| --- | --- | --- |
| **CISA** | Cybersecurity and Infrastructure Security Agency | The US agency that maintains the KEV catalog and provides security guidance. |
| **CPE** | Common Platform Enumeration | A structured name for a product, platform and version. It helps compare inventory against published vulnerability criteria. |
| **CSE** | Communications Security Establishment Canada | The parent agency of the Canadian Centre for Cyber Security (Cyber Centre), whose advisories Stovecoil imports. |
| **CVE** | Common Vulnerabilities and Exposures | A standardized identifier for a disclosed vulnerability, not proof that a particular system is affected. |
| **CVSS** | Common Vulnerability Scoring System | A score describing the severity of a vulnerability, distinct from the likelihood of exploitation. |
| **EPSS** | Exploit Prediction Scoring System | An estimate of the probability a published CVE will be exploited in the wild in the next 30 days. It is not the risk to a particular asset. |
| **FIRST** | Forum of Incident Response and Security Teams | The organization behind standards and resources including CVSS and EPSS. |
| **GET / HEAD** | HTTP request methods (names, not abbreviations) | GET requests a resource; HEAD requests response headers without its normal body. Use only within explicitly authorized scope. |
| **KEV** | Known Exploited Vulnerabilities | CISA's catalog of vulnerabilities known to have been exploited; membership is a prioritization signal, not authorization. |
| **NISTIR** | NIST Interagency or Internal Report | A technical report published by the US National Institute of Standards and Technology. |
| **NVD** | National Vulnerability Database | A US government-maintained database that adds vulnerability details and references. |
| **OT / ICS** | Operational technology / industrial control systems | Systems that monitor or control physical processes. A research tool is not a qualified controller, and evidence is not authority to act. |

## Common programs and network terms

| Term | Full name or meaning | In plain language |
| --- | --- | --- |
| **OS** | Operating system | The software, such as Linux, Windows or macOS, that manages programs and hardware. |
| **CPU** | Central processing unit | The main general-purpose processor that runs ordinary program instructions. |
| **GPU** | Graphics processing unit | A processor designed for many calculations at once; it can handle graphics and some computing tasks. |
| **NPU** | Neural processing unit | A specialized processor for supported machine-learning calculations; not a general substitute for a CPU. |
| **NUMA** | Non-uniform memory access | Some memory is physically closer to particular processor cores, so access costs differ. Choosing nearby memory can help, but a preference is not proof of placement. |
| **API** | Application programming interface | The agreed functions or messages one program uses to request something from another. |
| **ABI** | Application binary interface | The detailed rules for how compiled programs or libraries exchange data and make calls. |
| **FFI** | Foreign function interface | A way for code written in different languages, such as Rust and C++, to call one another. |
| **IPC** | Inter-process communication | Messages or data passed between programs running in separate processes. |
| **SDK** | Software development kit | Tools and libraries developers use to build something for another platform or service. |
| **UPM** | Unity Package Manager | Unity's system for installing and organizing software packages. |
| **CLI** | Command-line interface | The text commands a person runs in a terminal. |
| **UI** | User interface | The controls and displays a person interacts with. |
| **WASM / Wasm** | WebAssembly | A portable program format. It can run in a constrained environment, but the format alone is not a complete security sandbox. |
| **WASI** | WebAssembly System Interface | A standard interface through which a WebAssembly program can request selected operating-system services, if the host permits them. |
| **JIT** | Just-in-time compilation | Turning program instructions into machine code while a program runs. |
| **CI** | Continuous integration | Automatic checks that build and test changes. A green check is not proof of production or hardware qualification. |
| **PR** | Pull request | A proposed change to the repository that can be reviewed before merging. |
| **ID** | Identifier | A label used to distinguish one object or record from another; not proof of identity by itself. |
| **UUID** | Universally unique identifier | A widely used format for creating distinct identifiers. |
| **JSON** | JavaScript Object Notation | A text format for structured information such as named fields and lists. |
| **JSONL / NDJSON** | JSON Lines / newline-delimited JSON | One structured JSON record per line, making streams or logs easier to process incrementally. |
| **CSV** | Comma-separated values | A text table often opened in spreadsheet programs. |
| **XML** | Extensible Markup Language | A text format that encloses structured information in labeled tags. |
| **RSS (feed)** | RSS web-feed format (commonly Really Simple Syndication) | A structured list of updates from a website. It is unrelated to resident memory. |
| **HTTP** | Hypertext Transfer Protocol | The request-and-response protocol used to transfer web content. |
| **HTTPS** | HTTP over TLS | Web traffic protected by an encrypted, authenticated transport. Application authorization is still separate. |
| **URL** | Uniform resource locator | An address that tells a program where to find a resource, such as a web page. |
| **IP** | Internet Protocol | The addressing and delivery system for packets across networks. |
| **TCP** | Transmission Control Protocol | A reliable, ordered stream of bytes between two endpoints. It does not encrypt messages by itself. |
| **UDP** | User Datagram Protocol | A lightweight packet transport that does not itself guarantee delivery, order or retry. |
| **DNS** | Domain Name System | The service that translates names such as example.org into network addresses. |
| **TLS** | Transport Layer Security | Encryption and authentication for data in transit. |
| **mTLS** | Mutual Transport Layer Security | Both endpoints authenticate each other, usually with certificates. This does not by itself grant permission to perform every action. |
| **CA** | Certificate authority | An organization or service that issues or validates certificates used to establish trust. |
| **SHA-256 / SHA-512** | Secure Hash Algorithm, 256-bit / 512-bit | A digital fingerprint of data that can help detect changes when checked against a trusted expected value. A hash alone is not a signature. |
| **DOI** | Digital Object Identifier | A durable citation link to a publication or research object. A paper DOI is not a software-release tag. |
| **CC BY 4.0** | Creative Commons Attribution 4.0 International | A license that allows reuse with credit to the creator, subject to its terms. |
| **OSS** | Open-source software | Software whose source is available under a license granting specified rights. |
| **UTC** | Coordinated Universal Time | A global time reference used for release timestamps. |
| **OCI** | Open Container Initiative | Standards for packaging and running containers or container images. |
| **QoS** | Quality of service | How well a service meets needs for timely, reliable and fair delivery, rather than speed alone. |
| **MB / MiB; GB / GiB** | Megabytes / mebibytes; gigabytes / gibibytes | Decimal units use powers of 1,000; binary units use powers of 1,024. Keep the units used by the measurement. |

## Ecosystem format names

| Term | Full name or meaning | In plain language |
| --- | --- | --- |
| **BRK1 / BRK2** | Broker wire-format identifiers, versions 1 and 2 | The two binary message formats used for requests and replies with Overhauled. Version 2 uses labeled fields; neither format itself authenticates a connection. |
| **WSM1** | Project-specific WebAssembly task and lifecycle identifier | Identifies messages carrying compatible WebAssembly tasks and lifecycle requests; it does not make code trusted. |
| **YKSW** | Project-specific supervised worker protocol identifier | Identifies the bounded input/output messages exchanged with a separate WebAssembly worker process. |
| **YCR1** | Project-specific crawler extractor interface identifier | Identifies the WebAssembly interface that extracts bounded web-page information, such as titles and links. |
| **YCE1** | Project-specific crawler execution interface identifier | Identifies the optional page-processing interface used on worker-local data. It is separate from the extractor and does not grant network access. |
| **ADI / ADI1** | Project-specific name and wire identifier | ADI names existing discovery/placement and optional tuning interfaces, depending on the repository; ADI1 identifies the separate ADI binary message format. The source does not establish a full spelling of ADI, so its name is kept unchanged. |
| **VCF** | Variable Context Fabric | YuKKi-OS's opt-in way to track context, dependencies, decisions and execution status for registered variables. Context is not permission. |

## Technical ideas in everyday language

| Term | Full name or meaning | In plain language |
| --- | --- | --- |
| **Backend / adapter** | Execution implementation / connector | A backend performs work using a particular implementation. An adapter translates the request to a compatible interface. |
| **Bounded / backpressure** | Limited resources / slowing or rejecting admission | Queues, memory, time or work have explicit ceilings. When capacity is reached, the system limits new work instead of growing without control. |
| **Opt-in / fail closed** | Explicitly enabled / reject when safety checks cannot be met | An optional feature is not enabled automatically. If required policy or verification is absent, the safe default is to refuse the relevant action. |
| **Sandbox** | Restricted execution environment | An environment that limits which files, processes or network resources a program can access. Boundaries vary by host and setup. |
| **Telemetry / attestation** | Reported measurements / independently verifiable claims | Telemetry describes what was observed or reported. Attestation needs separate trust and verification; one is not proof of the other. |
| **Provenance** | Evidence history | The record of the source, time, version and transformations of data or a claim. |
| **DoS / DDoS** | Denial of service / distributed denial of service | Attempts to prevent a service from being usable; distributed denial involves multiple sources. Local limits do not replace upstream network protection. |
| **RFC** | Request for Comments | A numbered technical publication often used to define or document Internet standards. |
| **MIT license** | Named permissive software license | A license permitting reuse under its stated terms, separate from research-publication licenses. |

## Reading the documentation

Read [security model](SECURITY_MODEL.md), [CVE intelligence](CVE_INTELLIGENCE.md), [EPSS intelligence](EPSS_INTELLIGENCE.md) and [crawler interoperability](CRAWLER_INTEGRATION.md). CVSS is severity, EPSS is a prediction of observed exploitation probability, KEV is an observed-exploitation catalog, and CPE identifies products. None establishes authorization or proves a specific asset is exploitable. Authoritative terminology: [FIRST CVSS](https://www.first.org/cvss/), [FIRST EPSS](https://www.first.org/epss/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [NVD](https://nvd.nist.gov/) and the [Canadian Cyber Centre](https://www.cyber.gc.ca/en/about-cyber-centre).

When adding terminology, spell out its established meaning on first use in explanatory prose, briefly explain why it matters, and link here for detail. Keep command lines, code, protocol fields, and identifiers unchanged.
