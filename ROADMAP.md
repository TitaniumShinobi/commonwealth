// Commonwealth Roadmap

**THE PEOPLE’S NETWORK.**

**FREE TO PARTICIPANTS. INDEPENDENTLY OPERATED.**

**CLASSICAL ACCESS. REPRODUCIBLE QUANTUM RESEARCH.**

1. **Finish the service rubric.** [STEP 1 PASS]
   - Use [COMMONWEALTH.md](COMMONWEALTH.md) as the working draft. Carry forward its approved flows, interfaces and Security boundaries.
   - Add worked superposition and measurement, LIFE Containerism and rematerialization, and a comparison of bilateral signed records, witnessed logs and blockchain consensus. Keep telemetry provenance, measurement and verdict separate.
   - QC + CleanGPT: score every changed requirement against the source decision and an observable result. Record a revision-bound verdict. Keep the website rubric separate.

2. **Pin the cloud implementation baseline.** [STEP 2 AGREED · HYDRO]
   - Scout records the exact repository revision and available cloud runner. Designer and EngineerGPT agree on the first topology, commands, fixtures, recovery limits and acceptance receipts.
   - Arbiter resolves blocking product decisions. Pad implements the agreed scope. QC checks the resulting revision independently and CleanGPT checks the operator materials.
   - Use the existing HYDRO roles for development. The product runtime operates without HYDRO, MDBO, AUTO, Chatty CLI or an AI model.

3. **Start the classical network simulation.** [STEP 3 PASS · CLOUD SIMULATION]
   - Use two operator instances with separate keys, policies, and administrative access, plus one protected service and one independent control workload.
   - Exercise device attachment, address, gateway and resolver provisioning, forwarding and isolation in the selected test topology. Record the configuration, exact run commands and observations.
   - Keep the simulated site path distinct from a real field access result.

4. **Finish first peer exchange and service discovery.** [STEP 4 PASS · CLOUD SIMULATION]
   - Start a peer with an empty service cache. Enroll each operator locally, verify the discovery locator and publication authority, and resolve the first service endpoint.
   - Exercise a permitted request, a destination-policy denial, a moved endpoint, expiry, conflicting and stale records, and peer exit. Score authenticated unavailability, timeout and TLS failure separately.
   - Receipt: exact operator and configuration revisions, lookup and binding decisions, request outcomes, and evidence that unrelated exchanges continue.

5. **Complete household controls and crossing cleanup.** [STEP 5 PASS · CLOUD SIMULATION]
   - Exercise tenant and management separation, enrolled device and workload identities, scoped grants, isolated application execution and current-policy checks. Verify withdrawal against active and queued work.
   - Close one crossing while the sender retries. Invalidate its authorization and clear the temporary state within its defined boundary. Verify that both domains and an unrelated crossing keep operating.
   - Treat cleanup of retained material as a separately approved scope. Keep laboratory memory under its own local lease and apparatus lifecycle.

6. **Complete the first routine rematerialization test.** [STEP 6 PASS · CLOUD SIMULATION]
   - Accepted implementation: [`fab802f`](https://github.com/TitaniumShinobi/commonwealth/commit/fab802f3da5f9037db346b90eb4896fe91f0643d), integrated into `main`. QC and CleanGPT independently passed the same revision.
   - [GitHub Actions receipts](https://github.com/TitaniumShinobi/commonwealth/actions/runs/45648022747/job/139324216389) · [archived evidence](https://github.com/TitaniumShinobi/commonwealth/actions/runs/45648022747/artifacts/15037809525). Smoke first, 219 regression checks, and two clean Step 6 executions with 852 checks each across 11 cases. All 11 semantic replays matched.
   - One authorized restore committed. B read the verified record through revision 2 at tick 15 after loss at tick 10. Restored-data age was 2 ticks. B completed 21/21 operations with unchanged trust and policy. Zero unauthorized effects and zero founder/delegate interventions in the scored routine case. Separate audit challenges confirmed detection of off-plan and unaccounted effects.
   - Scope: synthetic modeled authority and fencing in the cloud. Production credential custody, privileged runner mutation, real host fencing, and independent organizational operation have separate evidence requirements.
   - Operator A’s authorized steward restores one service from a trusted backup onto a clean replacement host. Fence the old host, restore verified data and publish the replacement under the same logical service identity.
   - Operator B accepts the valid replacement under its existing trust and policy. B’s independent workload stays within its continuity limit. Record recovery time, restored-data age, and evidence of zero founder intervention.
   - Separately score revoked credentials, tampered backup and unauthorized rejoin. Exercise authority-store recovery without restoring stale policy or revocation state.

7. **Prepare the real Internet pilot.** [PREPARATION PASS · FIELD READINESS AND ACCEPTANCE UNVERIFIED · TARGET NOVEMBER 30, 2026 · LIVE ACTIVATION HELD]
   - QC and CleanGPT independently passed cloud preparation at [`0bdbd3b`](https://github.com/TitaniumShinobi/commonwealth/commit/0bdbd3bf76a201c55759bd26fad4bb952d2a507d). [Operator and rollback runbook](pilot/README.md) · [Field evidence template](pilot/field-receipt.json).
   - [Cloud job and receipts](https://github.com/TitaniumShinobi/commonwealth/actions/runs/45667937866/job/139395082561) · [Archived evidence](https://github.com/TitaniumShinobi/commonwealth/actions/runs/45667937866/artifacts/15048356714). Smoke first, 219 Step 3–5 regressions, two Step 6 executions of 852 checks each with 11 matching replay pairs, 105 deterministic Step 7 checks, and 47 isolated Linux checks passed.
   - **Wired cloud readiness PASS.** QC and CleanGPT independently passed `35ba6f03e697d3a6d64969d139a9274faa5683a9`. The guest used DHCP, DNS and TLS-verified public HTTPS through its sole route. Operator key binding, isolation, scoped crossing, durable withdrawal, connectivity recovery and rollback passed. [Activation bundle](pilot/activation/README.md) · [Smoke, Steps 3–9 and 11 regressions, and wired job](https://github.com/TitaniumShinobi/commonwealth/actions/runs/45745474327) · [Verified evidence](https://github.com/TitaniumShinobi/commonwealth/actions/runs/45745474327/artifacts/15082523252).
   - **iPad DNS bench receipt · PASS · December 28, 2026.** After the saved resolver was checked, a physical iPad requested one fresh name through the authenticated WireGuard tunnel. Commonwealth sent one answer. The gateway counted and dropped 16 subsequent packets from that peer to the answer address, confirming client use of the reply while web forwarding stayed closed. Checked guest rollback and disposal passed. QC and Clean independently reviewed the scoped bench evidence and agreed on the PASS verdict. Private runtime archive SHA-256 `f499b45171ee41bc4e677011df3459c5bcf395d8a6a738411035213f2a69d4ec`.
   - **Isolated Linux HTTPS bench receipt · PASS · December 28, 2026.** A Linux client loaded the expected test page over WireGuard with CA and hostname verification. The signed window limited forwarding to one IPv4 destination on TCP 443 and established replies. Manual rollback and automatic expiry each passed 33/33 checks. The physical setup contract passed 12/12 synthetic checks. QC and Clean independently reviewed the scoped bench evidence and agreed on the PASS verdict. Private runtime archive SHA-256 `b377504315d1873d499a98faeb417e350f6a4227e8102e74efb2eb87428415f4`.
   - **Physical iPad Safari HTTPS receipt · PASS · December 28, 2026.** The participant confirmed that Example Domain loaded through the saved WireGuard tunnel. The gateway authenticated the peer, answered one lookup for the approved host, and recorded 17 outbound packets and 20 return packets through the restricted HTTPS path. Checked manual rollback passed. The participant confirmed the tunnel was off and saved. QC and Clean independently reviewed the scoped bench evidence and agreed on the PASS verdict. Private runtime archive SHA-256 `4ffc917758a842cfc58c5883bd80d74b94da0aee3333780a96690dc06c49e581`. Full field acceptance uses the separate site and participant checks below.
   - Field readiness still requires direct site, operator, funding, upstream, equipment, and approved test-window evidence. Field acceptance requires the authorized ordinary-device run. Cloud evidence provides no field verdict.
   - Prepare this track alongside cloud simulation. Score readiness from site and service evidence.
   - Confirm one approved site, accountable operator and funding owner, permitted participant use, authorized upstream, compatible equipment, support and recovery responsibilities.
   - Use an existing authorized uplink when available. Starlink, fiber and terrestrial radio are candidates. Confirm the actual provider arrangement and any costs at the site.
   - Prepare the field runbook and rollback. Authorized field pass: a real participant gets a network configuration, resolves names and completes public HTTPS at $0. Score load, isolation, withdrawal, interruption and recovery separately.
   - Keep the target on the roadmap if evidence is missing. Record the unmet gate. Live activation requires explicit authorization.

8. **Start the Commonwealth Kit and LIFE reference node.** [STEP 8 PASS · CLOUD FIXTURE]
   - QC and CleanGPT independently passed [`3aa51ef`](https://github.com/TitaniumShinobi/commonwealth/commit/3aa51ef0117591f6803ec0971fef4bcd61768f21). Smoke first, full Steps 3–7 regressions and replay, then 65/65 signed Kit consumer checks. [GitHub Actions run](https://github.com/TitaniumShinobi/commonwealth/actions/runs/45684658070) · [Verified consumer receipts](https://github.com/TitaniumShinobi/commonwealth/actions/runs/45684658070/artifacts/15055463467).
   - The signed test Kit installed in a clean consumer and exercised service connection, node setup, and the simulated lab adapter. [Kit guide](kit/package/GUIDE.md).
   - Scope: controlled test signing, authenticated loopback, and simulated lab resources. Production signing, live service, separately administered custody, and physical experiments require separate evidence. UAT outreach has not started.
   - Package a versioned release with a verifiable trust root, client and node, documented commands, simulator, conformance fixtures and lab adapter interface.
   - LIFE operates the reference node, service, sandbox and release channels in the proposed operating model. Disclose LIFE as a reference peer and require local acceptance at enrollment.
   - Offer Connect to a service, Run a node and Connect a lab. Verify the entire software setup path on a clean supported environment.

9. **Finish guides, official plugins and independent setup.** [STEP 9 PASS · CLOUD FIXTURE]
   - QC + CleanGPT independently passed implementation `ec223d98f9e397718472c97ab0c8ead483f2773e`. [Smoke, Steps 3–8 regressions, and 149 Step 9 checks](https://github.com/TitaniumShinobi/commonwealth/actions/runs/45716605102). [Verified receipt archive](https://github.com/TitaniumShinobi/commonwealth/actions/runs/45716605102/artifacts/15070456485). UAT replication remains pending.
   - Provide guided clicks, equivalent how-to commands and optional official plugins for supported AI hosts. Cover installation, first exchange, common failures, upgrades, exit and restore.
   - Keep secrets and privileged controls under local authority. Demonstrate a rejected unauthorized plugin change, unchanged target state and no credential disclosure.
   - Use the local counterpart during a LIFE sandbox outage. A separate operator builds and publishes a compatible extension, then proves interoperability and unsupported-version handling with an independent peer.

10. **Expand baseline verification with CleanHouse and Zaelith.** [HELD · QUANTUM ACCEPTANCE PRIORITY]
   - Define portable baseline evidence for a device, a website or SaaS release, and a service or entity’s approved components, identity, authority and policy.
   - Have the restoring operator produce an integrity receipt with CleanHouse or a compatible verifier. Have the receiving operator make its own acceptance decision. Exercise one altered baseline, one valid restore and one closed crossing.
   - Evaluate Zaelith for explaining the resulting evidence through a supported plugin. Commonwealth setup, access, federation and recovery retain a complete path without either optional integration.

11. **Complete the simulated quantum workflow.** [STEP 11 PASS · CLOUD FIXTURE]
   - QC and CleanGPT independently passed `d080fa505661bc0a4b7589cc787c5aea1f30712a`. Smoke first, Steps 3–9 regressions, 71 browser and simulation checks across 10 trials, 10 matching fresh-process replays and verified artifact custody. [Actions run](https://github.com/TitaniumShinobi/commonwealth/actions/runs/45726720488) · [Evidence archive](https://github.com/TitaniumShinobi/commonwealth/actions/runs/45726720488/artifacts/15075535193).
   - Model endpoints, local leases, channel conditions, reservation, herald, delivery, cancellation, expiry and independent resource release. Publish initial states, measurement bases, scheduler and reproducibility settings.
   - Exercise superposition, entanglement and measurement as distinct model behaviors. Replay independently and score trace invariants. Label every result simulated.

   - **Hybrid architecture.** Preserve open federation, operator-controlled identity, deterministic capability decisions, revocation and client independence. Classical IP, DNS and TLS carry website traffic, authorization, reservations, timing, authenticated feed-forward and signed receipts. The quantum plane distributes entanglement, transfers state and produces instrument measurements. A quantum-link failure leaves unrelated classical traffic available. QKD, if ever adopted, supplies key material to a separately authenticated system. Browser HTTPS and authorization remain required. First proof uses a direct quantum link and requires no repeater.
   - **Browser acceptance.** On an isolated cloud runner, join the fixture network and navigate a real browser to `https://lab.example`. Observe an actual DNS query and answer, IP route to the gateway, TCP port 443, trusted TLS with matching hostname and SNI, explicit gateway-to-origin HTTPS mapping and asset loads. Use an existing HTTPS origin without repackaging. Publish the port and transport matrix, resolver configuration, routes and access rules. Distinguish Ethernet or Wi-Fi attachment and IP provisioning from WAN transit and application service identity. Verify wrong-name certificate and unauthorized operation denials.
   - **Quantum acceptance.** Click **Run state transfer**. Correlate the authorized HTTPS request with two simulated endpoint workers, a shared Bell pair, a sender Bell measurement, two classical result bits and the receiver's conditional correction and measurement. Cover the six Pauli eigenstates with X, Y and Z measurements, and demonstrate loss of coherence with dephasing and failure with missing classical bits. With the modeled quantum link unavailable, verify the website still loads and the operation reports an unavailable result. Record separate browser, classical control and simulated quantum outcomes under common run and trial IDs. Publish configuration, shots, seeds, counts, controls and replay receipt. Run smoke first, regressions second and end-to-end acceptance third in GitHub Actions. QC and CleanGPT independently review the exact revision.
   - **UAT gate.** Require the Step 11 end-to-end simulation PASS and the Step 12 physical test protocol before any faculty walkthrough. Outreach remains on hold and requires separate authorization. Once authorized, show the signed Kit, actual browser path, simulated transfer and negative controls, classical denial and recovery receipts, and physical protocol. Ask one faculty sponsor and one supervised student team to independently reproduce the simulation using their own operator credentials and return evidence and guide gaps. Discuss student development only after replication.


12. **Establish LIFE’s flagship physical lab.** [LAB QUALIFICATION]
   - Specify two physical endpoints, the qubit encoding, entanglement source and distribution link, sender Bell measurement, authenticated classical uplink and feed-forward, receiver readout, timing and loss budgets, calibration and instrument identities. Use polarization-encoded photons over a controlled laboratory fiber path as the first candidate. Specify a source, polarization preparation and analyzers, sender Bell-measurement apparatus, detectors, time taggers, synchronization and recipient correction capability. Select and qualify the actual hardware and authorized media before scheduling. Starlink, fiber or radio may supply classical IP access. Entanglement distribution requires a qualified quantum path.
   - Pre-register blinded randomized six-state preparation, X/Y/Z measurements and analysis, shot and herald eligibility rules, handling of missing data, noise and classical controls, and confidence bounds. Keep signed operator receipts and raw instrument outcomes distinct. Require the lower confidence bound on mean fidelity to exceed the applicable classical benchmark for the declared protocol and evaluate usable rate and losses separately. Archive raw time-stamped records, calibration and linked browser, control and measurement receipts. Stage the protocol only. Physical execution requires separate approval.
   - Run the same browser workflow against an approved lab gateway. Verify DNS, TLS on TCP 443, origin assets and an authorized operation. Bind each request to a blinded state preparation at A, heralded pair distribution, sender Bell outcome, two authenticated feed-forward bits over IP, B's local correction or tracked equivalent, and B's measurement. Confirm an interrupted quantum link leaves the website available and ends the trial without a fabricated result.
   - Run blocked-link, omitted-feed-forward and coherence-loss controls. For the uniformly sampled six-state single-qubit teleportation protocol, pre-register a one-sided 95% lower confidence bound above the classical measure-and-prepare fidelity of 2/3 under the declared eligibility assumptions. Fix the sample plan before collection, conceal preparation labels from receiver and scoring until data freeze, and report the fidelity, success rate and basis-dependent losses together. Stop if calibration, pair identity or record linkage fails.
   - Qualify equipment and local lease enforcement. A guided software setup cannot replace instrument calibration or physical qualification.
   - Keep public Internet access independent of laboratory interruption. Verify that both labs release or reconcile their own allocations before closing a run.
   - **UAT facilities and expertise assessment.** After the Step 11 presentation gate and separate outreach approval, share the proposed apparatus, controls, instrumentation, fabrication, calibration and supervision requirements. Ask UAT which defined task it can support or whether it can refer LIFE to a qualified laboratory. Record the available facilities, access conditions, responsible staff and costs before assigning physical work.

13. **Verify physical quantum operation and telemetry.** [INDEPENDENT PROOF]
   - Perform an authorized physical experiment only after lab approvals. Retain linked trial and instrument IDs, eligible and rejected attempts, calibrated outcomes, uncertainty, fidelity and usable-pair rate.
   - Score herald detection, eligible delivery, measured entanglement and reproduction separately. Have a second independently administered lab recompute the result and follow the reproduction protocol.
   - Test the distinction between a closed classical crossing and a retained pair under local lease. Any later teleportation uses a fresh authorized classical path and consumes the pair.
   - **UAT physical research contribution.** After LIFE has a defined experiment, qualified facilities and the necessary approvals, ask UAT for a specific contribution matched to verified capability. Options include a classical controller, measurement analysis or supervised replication with a qualified lab. Agree on deliverables, evidence, safety responsibilities, credit and data terms.

14. **Decide where distributed consensus belongs.** [BLOCKCHAIN COMPARISON]
   - Exercise bilateral signed records and witnessed checkpoints for claims that require attribution and audit. Identify an actual shared record with competing authorized writes before advancing blockchain.
   - Compare authority, cost, ordering, finality, partition operation and recovery for each model. If consensus is selected, prove the chosen record’s behavior with independent validators.

15. **Prepare institutional and sustainable operating agreements.** [PARALLEL]
   - Develop a review-ready technical or digital-inclusion collaboration proposal for relevant Commonwealth institutions. Identify beneficiaries, prospective host, contributions, expected evidence and costs.
   - Define site funding, support, capacity, sponsor transfer and orderly closure while preserving free-to-user access. Track exploratory, submitted and accepted status distinctly.
   - **UAT partnership and endorsement decision.** After independent replication, review the receipts with the faculty sponsor and assess whether to propose a formal research partnership, defined development assistance or an institutional endorsement. Specify exactly what each party would commit to and who has authority to approve it. Faculty or student participation alone grants no endorsement. Any request or public statement requires separate authorization.

16. **Publish the independent operator release.** [RELEASE GATE]
   - Verify license and contribution terms with the rights holder, reproducible packages and docs, operator recovery, independent conformance, and appropriate security and support evidence.
   - Pick the release scope from the evidence that passed. Track real access, classical federation, simulation and physical quantum claims separately.
   - Complete independent QC and CleanGPT review of the exact release candidate and receipts before publishing through the approved channels.

Sources: [COMMONWEALTH.md](COMMONWEALTH.md) · [CleanHouse roadmap template](https://github.com/TitaniumShinobi/cleanhouse/blob/master/ROADMAP.md) · LIFE Technology Master Roadmap, product portfolio and chronological order · Commonwealth project brief and Commonwealth Launch Plan discussions · Pre-reset AI Conversations Backup, historical HYDRO and rematerialization context.
