import React from 'react';
import { Icons } from '../common/Icons';

interface FimDiffModalProps {
  diffData: { path: string; diff: string } | null;
  onClose: () => void;
}

export const FimDiffModal: React.FC<FimDiffModalProps> = ({
  diffData,
  onClose,
}) => {
  if (!diffData) return null;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-dialog" style={{ maxWidth: '780px' }} onClick={e => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <h2 style={{ fontSize: '0.875rem', fontWeight: 700, color: 'var(--color-text-primary)' }}>
              File Integrity Unified Diff Inspection
            </h2>
            <div className="font-mono" style={{ fontSize: '0.75rem', color: 'var(--color-warning)', marginTop: '2px' }}>
              {diffData.path}
            </div>
          </div>
          <button className="btn btn-ghost btn-icon" onClick={onClose}>
            <Icons.X size={18} />
          </button>
        </div>

        <div className="modal-body" style={{ padding: '10px 12px' }}>
          <pre
            style={{
              padding: '10px 12px',
              backgroundColor: 'var(--code-bg)',
              color: 'var(--code-text)',
              borderRadius: 'var(--radius-md)',
              border: '1px solid var(--color-border)',
              fontFamily: 'var(--font-mono)',
              fontSize: '0.78125rem',
              lineHeight: 1.6,
              overflowX: 'auto',
              maxHeight: '450px',
            }}
          >
            {diffData.diff.split('\n').map((line, idx) => {
              const isAdded = line.startsWith('+');
              const isRemoved = line.startsWith('-');
              const isHunk = line.startsWith('@');

              return (
                <div
                  key={idx}
                  style={{
                    color: isAdded ? 'var(--color-success)' : isRemoved ? 'var(--color-critical)' : isHunk ? 'var(--color-primary)' : 'var(--color-text-secondary)',
                    backgroundColor: isAdded ? 'var(--color-success-subtle)' : isRemoved ? 'var(--color-critical-subtle)' : 'transparent',
                    padding: '1px 6px',
                    borderRadius: '2px',
                  }}
                >
                  {line}
                </div>
              );
            })}
          </pre>
        </div>
      </div>
    </div>
  );
};
