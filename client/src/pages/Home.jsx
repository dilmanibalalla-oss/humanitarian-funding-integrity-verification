import React, { useEffect, useState } from "react";
import { api } from "../api.js";
import { Card, Table, ErrorBox } from "../components.jsx";

export default function Home({ status, go }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => { api("/o1").then(setData).catch((e) => setError(e.message)); }, []);
  return (
    <>
      <ErrorBox error={error} />
      <Card title="What this prototype does">
        <p>It tests one research question: <b>under which attacker and digest-holder conditions does a permissioned blockchain evidence layer reveal unauthorised changes to published funding records that the strongest simple database method does not, and at what cost?</b></p>
        <p>Three systems receive the same real records: a <b>plain baseline</b>, a <b>comparator</b> (hash-chained audit log + external digest) and the <b>ledger</b> (smart contract with tokens and salted digests only).</p>
        <p className="muted">Steps: O3 (load real data) → O4 (run attacks, timing, privacy) → O5 (see the verdict).</p>
      </Card>
      {status && (
        <Card title="Blockchain network (local development chain)">
          <Table columns={[{ key: "k", label: "Role" }, { key: "v", label: "Address" }]}
            rows={[{ k: "EvidenceLedger contract", v: status.chain.contract }, ...Object.entries(status.chain.roles).map(([k, v]) => ({ k, v }))]} />
          <p className="muted">Keys come from Hardhat's public test mnemonic. They are for local research only.</p>
        </Card>
      )}
    </>
  );
}
