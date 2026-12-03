"""
Explainable Statistical Anomaly Engine.
Calculates mathematically traceable Z-scores with strict per-endpoint baseline isolation
and mathematical guards (std dev floor, minimum sample count, and min absolute shift).
"""
import math
from typing import Optional, List
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.models.baseline import EndpointBaseline
from backend.app.models.anomaly import AnomalyRecord

class StatisticalEngine:
    @staticmethod
    def update_baseline_and_evaluate(
        db: Session,
        endpoint_id: str,
        metric_name: str,
        observed_value: float,
        title: str,
        min_abs_change: float = 0.0
    ) -> Optional[AnomalyRecord]:
        """
        Updates the per-endpoint isolated baseline and evaluates whether observed_value is an anomaly.
        Guards:
          1. Per-Endpoint Isolation: strictly scoped to endpoint_id.
          2. Min samples threshold: requires >= 10 samples before detection fires.
          3. Standard deviation floor: prevents division-by-zero on flat periods.
          4. Minimum absolute change: filters out trivial micro-variations.
        """
        # 1. Fetch or create baseline specifically for this endpoint and metric
        baseline = (
            db.query(EndpointBaseline)
            .filter_by(endpoint_id=endpoint_id, metric_name=metric_name)
            .first()
        )

        if not baseline:
            baseline = EndpointBaseline(
                endpoint_id=endpoint_id,
                metric_name=metric_name,
                mean=observed_value,
                std_dev=0.0,
                sample_count=1,
                window_size=settings.STAT_BASELINE_WINDOW_SIZE,
                min_value=observed_value,
                max_value=observed_value,
                recent_samples=[observed_value],
            )
            db.add(baseline)
            db.commit()
            return None

        # Check if baseline is warm enough for detection
        is_warm = baseline.sample_count >= settings.STAT_MIN_SAMPLES_REQUIRED
        
        # Effective standard deviation with mathematical floor guard
        effective_std_dev = max(baseline.std_dev, settings.STAT_STD_DEV_FLOOR)
        abs_diff = abs(observed_value - baseline.mean)

        anomaly: Optional[AnomalyRecord] = None

        if is_warm and abs_diff >= min_abs_change:
            # Mathematical Z-Score Formula: z = (observed - baseline_mean) / baseline_std_dev
            z_score = (observed_value - baseline.mean) / effective_std_dev
            abs_z = abs(z_score)

            if abs_z >= settings.Z_SCORE_MEDIUM:
                if abs_z >= settings.Z_SCORE_CRITICAL:
                    severity = "CRITICAL"
                elif abs_z >= settings.Z_SCORE_HIGH:
                    severity = "HIGH"
                else:
                    severity = "MEDIUM"

                direction = "spike above" if z_score > 0 else "drop below"
                evidence = (
                    f"Observed value {observed_value:.2f} represents a statistical {direction} "
                    f"of Z={z_score:.2f} standard deviations from endpoint baseline mean of {baseline.mean:.2f} "
                    f"(std_dev={effective_std_dev:.2f}, N={baseline.sample_count} samples). "
                    f"Threshold: |Z| >= {settings.Z_SCORE_MEDIUM} (Severity: {severity})."
                )

                anomaly = AnomalyRecord(
                    endpoint_id=endpoint_id,
                    detection_type="STATISTICAL",
                    rule_id=f"STAT-{metric_name.upper().replace('_', '-')}",
                    title=f"{title} (Z={z_score:.1f})",
                    severity=severity,
                    metric_name=metric_name,
                    z_score=round(z_score, 2),
                    baseline_mean=round(baseline.mean, 2),
                    baseline_std_dev=round(effective_std_dev, 2),
                    observed_value=round(observed_value, 2),
                    plain_english_evidence=evidence,
                    status="OPEN",
                    details={
                        "sample_count": baseline.sample_count,
                        "raw_z_score": z_score,
                        "min_baseline": baseline.min_value,
                        "max_baseline": baseline.max_value,
                    }
                )

        # 2. Update rolling baseline using sliding window
        samples = list(baseline.recent_samples or [])
        samples.append(observed_value)
        if len(samples) > baseline.window_size:
            samples.pop(0)

        n = len(samples)
        new_mean = sum(samples) / n
        if n > 1:
            variance = sum((x - new_mean) ** 2 for x in samples) / (n - 1)
            new_std_dev = math.sqrt(variance)
        else:
            new_std_dev = 0.0

        baseline.recent_samples = samples
        baseline.sample_count = baseline.sample_count + 1
        baseline.mean = round(new_mean, 4)
        baseline.std_dev = round(new_std_dev, 4)
        baseline.min_value = min(samples)
        baseline.max_value = max(samples)

        db.add(baseline)
        db.commit()

        return anomaly

    @classmethod
    def evaluate_telemetry(cls, db: Session, telemetry) -> List[AnomalyRecord]:
        """Evaluates live hardware and socket telemetry for an endpoint."""
        anomalies: List[AnomalyRecord] = []
        ep_id = telemetry.endpoint_id

        # 1. CPU Utilization (requires >= 5.0% absolute shift to avoid idle jitter)
        cpu_anomaly = cls.update_baseline_and_evaluate(
            db=db,
            endpoint_id=ep_id,
            metric_name="cpu_percent",
            observed_value=telemetry.cpu_percent,
            title="Statistical CPU Utilization Spike",
            min_abs_change=settings.STAT_CPU_MIN_CHANGE,
        )
        if cpu_anomaly:
            anomalies.append(cpu_anomaly)

        # 2. RAM Utilization
        ram_anomaly = cls.update_baseline_and_evaluate(
            db=db,
            endpoint_id=ep_id,
            metric_name="ram_percent",
            observed_value=telemetry.ram_percent,
            title="Statistical Memory Consumption Shift",
            min_abs_change=5.0,
        )
        if ram_anomaly:
            anomalies.append(ram_anomaly)

        # 3. Process Count
        proc_anomaly = cls.update_baseline_and_evaluate(
            db=db,
            endpoint_id=ep_id,
            metric_name="process_count",
            observed_value=float(telemetry.process_count),
            title="Abnormal Process Fork Surge",
            min_abs_change=10.0,
        )
        if proc_anomaly:
            anomalies.append(proc_anomaly)

        # 4. Outbound Network Socket Count
        sock_anomaly = cls.update_baseline_and_evaluate(
            db=db,
            endpoint_id=ep_id,
            metric_name="network_socket_count",
            observed_value=float(telemetry.network_socket_count),
            title="Outbound Network Sockets Spike",
            min_abs_change=15.0,
        )
        if sock_anomaly:
            anomalies.append(sock_anomaly)

        return anomalies
