"use client";

import { useEffect, useState } from "react";
import { fetchConfidencePolicy } from "./api";

export interface ConfidencePolicy {
  uncertain_threshold: number;
  malicious_threshold: number;
  trust_weights: Record<string, number>;
}

export const DEFAULT_CONFIDENCE_POLICY: ConfidencePolicy = {
  uncertain_threshold: 0.4,
  malicious_threshold: 0.75,
  trust_weights: {
    VERIFIED: 1.0,
    CORROBORATED: 0.6,
    UNTRUSTED: 0.2,
  },
};

/**
 * Reads the backend's active confidence policy so the UI displays the same
 * thresholds the decision engine and agent prompt use. Falls back to the
 * documented defaults if the API is unreachable.
 */
export function useConfidencePolicy(): ConfidencePolicy {
  const [policy, setPolicy] = useState<ConfidencePolicy>(DEFAULT_CONFIDENCE_POLICY);

  useEffect(() => {
    let cancelled = false;
    fetchConfidencePolicy()
      .then((data) => {
        if (cancelled || !data) return;
        if (
          typeof data.uncertain_threshold === "number" &&
          typeof data.malicious_threshold === "number"
        ) {
          setPolicy({
            uncertain_threshold: data.uncertain_threshold,
            malicious_threshold: data.malicious_threshold,
            trust_weights: data.trust_weights || DEFAULT_CONFIDENCE_POLICY.trust_weights,
          });
        }
      })
      .catch(() => {
        // Keep defaults; the static explanation remains accurate for the default policy.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return policy;
}
