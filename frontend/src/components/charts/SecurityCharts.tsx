import React, { useState } from 'react';

// --------------------------------------------------------------------------
// 1. Security Event Timeline Area Chart (Responsive SVG)
// --------------------------------------------------------------------------
interface TimelineDataPoint {
  time: string;
  count: number;
}

interface EventTimelineChartProps {
  data: TimelineDataPoint[];
  title?: string;
  timeRange?: string;
  onTimeRangeChange?: (range: string) => void;
}

export const EventTimelineChart: React.FC<EventTimelineChartProps> = ({
  data,
  title = 'Security Event Volume Over Time',
  timeRange = '24h',
  onTimeRangeChange,
}) => {
  const [hoverIndex, setHoverIndex] = useState<number | null>(null);

  const width = 650;
  const height = 150;
  const padding = { top: 16, right: 16, bottom: 28, left: 38 };

  const plotWidth = width - padding.left - padding.right;
  const plotHeight = height - padding.top - padding.bottom;

  const maxVal = Math.max(5, ...data.map(d => d.count));
  const minVal = 0;

  const points = data.map((d, idx) => {
    const x = padding.left + (idx / Math.max(1, data.length - 1)) * plotWidth;
    const y = padding.top + plotHeight - ((d.count - minVal) / (maxVal - minVal || 1)) * plotHeight;
    return { x, y, ...d };
  });

  const linePath = points.length > 0
    ? points.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ')
    : '';

  const areaPath = points.length > 0
    ? `${linePath} L ${points[points.length - 1].x.toFixed(1)} ${padding.top + plotHeight} L ${points[0].x.toFixed(1)} ${padding.top + plotHeight} Z`
    : '';

  return (
    <div className="card" style={{ display: 'flex', flexDirection: 'column' }}>
      <div className="card-header">
        <div>
          <div style={{ fontWeight: 600, fontSize: '14px', color: 'var(--color-text-primary)' }}>
            {title}
          </div>
          <div style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '2px' }}>
            Event ingestion velocity across active collectors
          </div>
        </div>

        {onTimeRangeChange && (
          <div style={{ display: 'flex', gap: '4px' }}>
            {['1h', '6h', '24h', '7d'].map(r => (
              <button
                key={r}
                className={`btn btn-sm ${timeRange === r ? 'btn-primary' : 'btn-ghost'}`}
                onClick={() => onTimeRangeChange(r)}
              >
                {r.toUpperCase()}
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="card-body" style={{ padding: '10px 14px', position: 'relative' }}>
        {data.length === 0 ? (
          <div style={{ height: '150px', display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--color-text-muted)', fontSize: '0.75rem' }}>
            No timeline event volume recorded in current temporal window.
          </div>
        ) : (
          <div style={{ width: '100%', overflowX: 'hidden' }}>
            <svg viewBox={`0 0 ${width} ${height}`} style={{ width: '100%', height: 'auto', display: 'block' }}>
              <defs>
                <linearGradient id="eventAreaGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#2563EB" stopOpacity="0.35" />
                  <stop offset="100%" stopColor="#2563EB" stopOpacity="0.01" />
                </linearGradient>
              </defs>

              {/* Grid Lines */}
              {[0, 0.25, 0.5, 0.75, 1].map((ratio, i) => {
                const y = padding.top + plotHeight * (1 - ratio);
                const val = Math.round(minVal + ratio * (maxVal - minVal));
                return (
                  <g key={i}>
                    <line
                      x1={padding.left}
                      y1={y}
                      x2={width - padding.right}
                      y2={y}
                      stroke="var(--color-border)"
                      strokeDasharray={ratio === 0 ? 'none' : '3 3'}
                      strokeWidth="1"
                    />
                    <text
                      x={padding.left - 8}
                      y={y + 3}
                      fill="var(--color-text-muted)"
                      fontSize="9"
                      textAnchor="end"
                      fontFamily="var(--font-mono)"
                    >
                      {val}
                    </text>
                  </g>
                );
              })}

              {/* Area Fill & Line */}
              <path d={areaPath} fill="url(#eventAreaGrad)" />
              <path d={linePath} fill="none" stroke="#2563EB" strokeWidth="2.5" strokeLinecap="round"
                style={{ filter: 'drop-shadow(0 0 8px rgba(37,99,235,0.65))' }} />

              {/* Data points & hover markers */}
              {points.map((p, i) => (
                <g key={i} onMouseEnter={() => setHoverIndex(i)} onMouseLeave={() => setHoverIndex(null)}>
                  <circle
                    cx={p.x}
                    cy={p.y}
                    r={hoverIndex === i ? 5 : 3}
                    fill={hoverIndex === i ? 'var(--color-primary)' : 'var(--color-surface)'}
                    stroke="var(--color-primary)"
                    strokeWidth="2"
                    style={{ cursor: 'pointer', transition: 'r 0.15s ease' }}
                  />
                  {/* X Axis Labels on selected intervals */}
                  {(i === 0 || i === Math.floor(points.length / 2) || i === points.length - 1) && (
                    <text
                      x={p.x}
                      y={height - 8}
                      fill="var(--color-text-secondary)"
                      fontSize="9"
                      textAnchor="middle"
                      fontFamily="var(--font-mono)"
                    >
                      {p.time}
                    </text>
                  )}
                </g>
              ))}
            </svg>

            {/* Hover Tooltip */}
            {hoverIndex !== null && points[hoverIndex] && (
              <div
                style={{
                  position: 'absolute',
                  top: '16px',
                  right: '20px',
                  backgroundColor: 'var(--color-surface-elevated)',
                  border: '1px solid var(--color-border)',
                  borderRadius: 'var(--radius-md)',
                  padding: '6px 12px',
                  fontSize: '0.75rem',
                  boxShadow: 'var(--shadow-sm)',
                  pointerEvents: 'none',
                }}
              >
                <div style={{ color: 'var(--color-text-muted)' }}>{points[hoverIndex].time}</div>
                <div style={{ fontWeight: 700, color: 'var(--color-primary)', marginTop: '2px' }}>
                  {points[hoverIndex].count} Events Ingested
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

// --------------------------------------------------------------------------
// 2. Alert Severity Distribution Donut Chart
// --------------------------------------------------------------------------
interface SeverityDistributionProps {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export const SeverityDonutChart: React.FC<SeverityDistributionProps> = ({
  critical,
  high,
  medium,
  low,
}) => {
  const total = critical + high + medium + low;

  const categories = [
    { label: 'Critical',   count: critical, color: '#EF4444' },
    { label: 'High',       count: high,     color: '#F59E0B' },
    { label: 'Medium',     count: medium,   color: '#6366F1' },
    { label: 'Low / Info', count: low,      color: '#2563EB' },
  ];

  // Calculate SVG arc parameters
  const size = 150;
  const strokeWidth = 20;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;

  let accumulatedPercent = 0;

  return (
    <div className="card" style={{ display: 'flex', flexDirection: 'column' }}>
      <div className="card-header">
        <div>
          <div style={{ fontWeight: 600, fontSize: '14px', color: 'var(--color-text-primary)' }}>
            Alert Severity Breakdown
          </div>
          <div style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '2px' }}>
            Active security incidents & anomalies by level
          </div>
        </div>
      </div>

      <div className="card-body" style={{ display: 'flex', alignItems: 'center', gap: '10px', padding: '8px 10px' }}>
        {/* Donut graphic */}
        <div style={{ position: 'relative', width: `${size}px`, height: `${size}px`, flexShrink: 0 }}>
          <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} style={{ transform: 'rotate(-90deg)' }}>
            {/* Background Track */}
            <circle
              cx={size / 2}
              cy={size / 2}
              r={radius}
              fill="transparent"
              stroke="var(--color-surface-hover)"
              strokeWidth={strokeWidth}
            />

            {/* Slices */}
            {total > 0 &&
              categories.map((c, i) => {
                if (c.count === 0) return null;
                const percent = c.count / total;
                const dashArray = `${percent * circumference} ${circumference}`;
                const dashOffset = -accumulatedPercent * circumference;
                accumulatedPercent += percent;

                return (
                  <circle
                    key={i}
                    cx={size / 2}
                    cy={size / 2}
                    r={radius}
                    fill="transparent"
                    stroke={c.color}
                    strokeWidth={strokeWidth}
                    strokeDasharray={dashArray}
                    strokeDashoffset={dashOffset}
                    style={{ transition: 'stroke-dasharray 0.3s ease' }}
                  />
                );
              })}
          </svg>

          {/* Centered Total */}
          <div
            style={{
              position: 'absolute',
              inset: 0,
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              textAlign: 'center',
            }}
          >
            <span style={{ fontSize: '0.875rem', fontWeight: 800, color: 'var(--color-text-primary)' }}>
              {total}
            </span>
            <span style={{ fontSize: '0.6875rem', color: 'var(--color-text-muted)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              Total Alerts
            </span>
          </div>
        </div>

        {/* Legend */}
        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: '10px' }}>
          {categories.map((c, i) => {
            const pct = total > 0 ? Math.round((c.count / total) * 100) : 0;
            return (
              <div key={i} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: '0.8125rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <span style={{ width: '10px', height: '10px', borderRadius: '2px', backgroundColor: c.color }} />
                  <span style={{ color: 'var(--color-text-primary)', fontWeight: 500 }}>{c.label}</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <span style={{ fontWeight: 700, color: 'var(--color-text-primary)' }}>{c.count}</span>
                  <span style={{ fontSize: '0.6875rem', color: 'var(--color-text-muted)', minWidth: '32px', textAlign: 'right' }}>
                    {pct}%
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};

// --------------------------------------------------------------------------
// 3. Top Alert Categories Horizontal Bar Chart
// --------------------------------------------------------------------------
interface CategoryItem {
  category: string;
  count: number;
}

interface TopCategoriesChartProps {
  data: CategoryItem[];
  title?: string;
}

export const TopCategoriesChart: React.FC<TopCategoriesChartProps> = ({
  data,
  title = 'Top Alert Rules & Categories',
}) => {
  const maxVal = Math.max(1, ...data.map(d => d.count));

  return (
    <div className="card" style={{ display: 'flex', flexDirection: 'column' }}>
      <div className="card-header">
        <div>
          <div style={{ fontWeight: 600, fontSize: '14px', color: 'var(--color-text-primary)' }}>
            {title}
          </div>
          <div style={{ fontSize: '12px', color: 'var(--color-text-secondary)', marginTop: '2px' }}>
            Most frequent detection triggers across monitored endpoints
          </div>
        </div>
      </div>

      <div className="card-body" style={{ padding: '8px 10px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
        {data.length === 0 ? (
          <div style={{ padding: '10px 12px', textAlign: 'center', color: 'var(--color-text-muted)', fontSize: '0.8125rem' }}>
            No category frequency data available.
          </div>
        ) : (
          data.slice(0, 5).map((item, idx) => {
            const pct = Math.round((item.count / maxVal) * 100);

            return (
              <div key={idx} style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem' }}>
                  <span style={{ fontWeight: 600, color: 'var(--color-text-primary)' }}>{item.category}</span>
                  <span className="font-mono" style={{ color: 'var(--color-text-secondary)', fontWeight: 600 }}>
                    {item.count} hits
                  </span>
                </div>
                <div
                  style={{
                    height: '8px',
                    width: '100%',
                    backgroundColor: 'var(--color-surface-hover)',
                    borderRadius: 'var(--radius-full)',
                    overflow: 'hidden',
                  }}
                >
                  <div
                    style={{
                      height: '100%',
                      width: `${pct}%`,
                      backgroundColor: idx === 0 ? '#2563EB' : idx === 1 ? '#3B82F6' : idx === 2 ? '#60A5FA' : idx === 3 ? '#93C5FD' : '#818CF8',
                      borderRadius: 'var(--radius-full)',
                      transition: 'width 0.4s ease',
                    }}
                  />
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
