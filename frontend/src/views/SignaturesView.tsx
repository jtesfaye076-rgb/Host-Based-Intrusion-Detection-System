import React, { useState } from 'react';
import { Icons } from '../components/common/Icons';

interface SignaturesViewProps {
  onExportBundle: () => Promise<any>;
  onImportBundle: (bundleJson: string) => Promise<any>;
}

export const SignaturesView: React.FC<SignaturesViewProps> = ({
  onExportBundle,
  onImportBundle,
}) => {
  const [exportedJson, setExportedJson] = useState<string | null>(null);
  const [importInput, setImportInput] = useState('');
  const [modalOpen, setModalOpen] = useState(false);

  const handleExport = async () => {
    const res = await onExportBundle();
    if (res) {
      setExportedJson(JSON.stringify(res, null, 2));
    }
  };

  const handleImport = async () => {
    if (!importInput.trim()) return;
    const ok = await onImportBundle(importInput);
    if (ok) {
      setModalOpen(false);
      setImportInput('');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div className="page-header">
        <div>
          <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
            Air-Gapped Signature Management
          </h1>
          <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
            Versioned threat intelligence bundles with cryptographic SHA-256 integrity verification for isolated networks
          </p>
        </div>

        <div style={{ display: 'flex', gap: '8px' }}>
          <button className="btn btn-secondary" onClick={handleExport}>
            <Icons.Download size={14} /> Export Air-Gap Bundle
          </button>
          <button className="btn btn-primary" onClick={() => setModalOpen(true)}>
            <Icons.Upload size={14} /> Import Air-Gap Bundle
          </button>
        </div>
      </div>

      {exportedJson && (
        <div className="card" style={{ padding: '8px 12px', borderLeft: '4px solid var(--color-primary)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
            <span style={{ fontWeight: 600, fontSize: '14px', color: 'var(--color-primary)' }}>
              Exported Air-Gapped Signature Bundle (Ready for Offline Deployment)
            </span>
            <button className="btn btn-ghost btn-sm" onClick={() => setExportedJson(null)}>
              Dismiss
            </button>
          </div>
          <textarea
            readOnly
            className="textarea font-mono"
            style={{ height: '140px', fontSize: '12px', backgroundColor: 'var(--code-bg)', color: 'var(--color-success)' }}
            value={exportedJson}
          />
        </div>
      )}

      {/* Info Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
        <div className="card" style={{ padding: '10px 12px' }}>
          <h3 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
            Cryptographic Integrity Guarantee
          </h3>
          <p style={{ fontSize: '13px', color: 'var(--color-text-secondary)', marginTop: '4px', lineHeight: 1.5 }}>
            Every exported air-gapped signature bundle includes a SHA-256 checksum calculated over canonical JSON keys. Upon import, the engine recalculates the checksum and rejects modified or corrupted bundles before any signature is hot-reloaded into memory.
          </p>
        </div>

        <div className="card" style={{ padding: '10px 12px' }}>
          <h3 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
            Air-Gapped Production Workflow
          </h3>
          <ol style={{ fontSize: '13px', color: 'var(--color-text-secondary)', marginTop: '4px', paddingLeft: '16px', lineHeight: 1.6 }}>
            <li>Generate signature bundle on internet-connected central management workstation.</li>
            <li>Transfer encrypted or physical JSON bundle to air-gapped network.</li>
            <li>Import via the modal; verify checksum match and signature load counts.</li>
          </ol>
        </div>
      </div>

      {/* Import Modal */}
      {modalOpen && (
        <div className="modal-backdrop" onClick={() => setModalOpen(false)}>
          <div className="modal-dialog" onClick={e => e.stopPropagation()}>
            <div className="modal-header">
              <h2 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
                Import Air-Gapped Signature Bundle
              </h2>
              <button className="btn btn-ghost btn-icon" onClick={() => setModalOpen(false)}>
                <Icons.X size={16} />
              </button>
            </div>
            <div className="modal-body">
              <p style={{ fontSize: '13px', color: 'var(--color-text-secondary)' }}>
                Paste the exported signature bundle JSON below. The cryptographic checksum will be verified automatically:
              </p>
              <textarea
                className="textarea font-mono"
                style={{ height: '180px', marginTop: '4px', fontSize: '12px' }}
                placeholder='{"bundle_version": "1.0", "checksum": "...", "bundle": { ... }}'
                value={importInput}
                onChange={e => setImportInput(e.target.value)}
              />
            </div>
            <div className="modal-footer">
              <button className="btn btn-secondary" onClick={() => setModalOpen(false)}>
                Cancel
              </button>
              <button className="btn btn-primary" onClick={handleImport} disabled={!importInput.trim()}>
                Verify & Load Signatures
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
