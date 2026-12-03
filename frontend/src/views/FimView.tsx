import React from 'react';
import { Icons } from '../components/common/Icons';

interface FimViewProps {
  fimRecords: any[];
  onRefresh: () => void;
  onOpenDiff: (id: number, path: string) => void;
  onRestore: (id: number) => void;
  onQuarantine: (id: number) => void;
}

export const FimView: React.FC<FimViewProps> = ({
  fimRecords,
  onRefresh,
  onOpenDiff,
  onRestore,
  onQuarantine,
}) => {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div className="page-header">
        <div>
          <h1 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--color-text-primary)' }}>
            File Integrity Monitoring (FIM)
          </h1>
          <p style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '1px' }}>
            Cryptographic SHA-256 baseline tracking, unified line-by-line diff inspection, and one-click restoration
          </p>
        </div>

        <button className="btn btn-secondary" onClick={onRefresh}>
          <Icons.Refresh size={14} /> Refresh FIM Audit
        </button>
      </div>

      <div className="table-container">
        <table className="table">
          <thead>
            <tr>
              <th>Status</th>
              <th>Protected File Path</th>
              <th>SHA-256 Hash</th>
              <th>Change Type</th>
              <th>Integrity Posture</th>
              <th>Remediation Actions</th>
            </tr>
          </thead>
          <tbody>
            {fimRecords.map(r => (
              <tr key={r.id}>
                <td>
                  <span className={`badge ${
                    r.change_type === 'MODIFIED' ? 'badge-warning' :
                    r.change_type === 'DELETED' ? 'badge-critical' : 'badge-clean'
                  }`}>
                    {r.change_type}
                  </span>
                </td>
                <td style={{ fontWeight: 600 }}>{r.file_path}</td>
                <td className="font-mono" style={{ fontSize: '12px' }}>
                  {r.sha256 ? `${r.sha256.slice(0, 16)}...` : 'N/A'}
                </td>
                <td>
                  {r.is_restored ? (
                    <span className="badge badge-clean">RESTORED</span>
                  ) : r.is_quarantined ? (
                    <span className="badge badge-critical">QUARANTINED</span>
                  ) : (
                    <span className="badge badge-warning">ACTIVE DEVIATION</span>
                  )}
                </td>
                <td style={{ fontSize: '12px', color: 'var(--color-text-secondary)' }}>
                  {r.is_restored ? 'Original verified baseline' : 'Untrusted filesystem state'}
                </td>
                <td>
                  <div style={{ display: 'flex', gap: '6px' }}>
                    {r.has_diff && (
                      <button
                        className="btn btn-secondary btn-sm"
                        onClick={() => onOpenDiff(r.id, r.file_path)}
                      >
                        View Diff
                      </button>
                    )}
                    <button
                      className="btn btn-primary btn-sm"
                      onClick={() => onRestore(r.id)}
                    >
                      Restore Baseline
                    </button>
                    <button
                      className="btn btn-danger-outline btn-sm"
                      onClick={() => onQuarantine(r.id)}
                    >
                      Quarantine
                    </button>
                  </div>
                </td>
              </tr>
            ))}
            {fimRecords.length === 0 && (
              <tr>
                <td colSpan={6} style={{ padding: '10px 12px', textAlign: 'center', color: 'var(--color-text-muted)' }}>
                  All files in protected baseline directory match known cryptographic hashes.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
