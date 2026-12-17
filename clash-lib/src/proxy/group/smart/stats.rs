//! Statistics and preference tracking for smart proxy group
//!
//! This module provides comprehensive statistics tracking and site preference
//! management.

use crate::common::utils::current_timestamp_secs;
use serde::{Deserialize, Serialize};

/// Unified site statistics and preference tracking
///
/// Combines performance metrics and site preference functionality.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiteStats {
    /// History of connection delays (milliseconds) - Public for bincode
    /// serialization
    pub delay_history: Vec<f64>,
    /// Track connection success/failure history - Public for bincode
    /// serialization
    pub success_history: Vec<bool>,
    /// Last time this site was accessed (Unix timestamp seconds)
    last_attempt_secs: u64,
}

const MAX_HISTORY_SIZE: usize = 10;

impl SiteStats {
    /// Create a new SiteStats instance
    pub fn new() -> Self {
        Self {
            delay_history: Vec::with_capacity(MAX_HISTORY_SIZE),
            success_history: Vec::with_capacity(MAX_HISTORY_SIZE),
            last_attempt_secs: current_timestamp_secs(),
        }
    }

    /// Calculate success rate for this site
    pub fn success_rate(&self) -> f64 {
        if self.success_history.is_empty() {
            return 1.0; // Optimistic default for new sites with no history
        }
        let success_count = self.success_history.iter().filter(|&&x| x).count();
        // Use integer arithmetic to avoid floating-point precision issues
        (success_count as f64) / (self.success_history.len() as f64)
    }

    /// Add a new connection result with optional session data
    pub fn add_result(&mut self, delay: f64, success: bool) {
        // Update delay history (only for successful connections)
        if success {
            if self.delay_history.len() >= MAX_HISTORY_SIZE {
                self.delay_history.remove(0);
            }
            self.delay_history.push(delay);
        }

        // Update success history
        if self.success_history.len() >= MAX_HISTORY_SIZE {
            self.success_history.remove(0);
        }
        self.success_history.push(success);

        self.last_attempt_secs = current_timestamp_secs();
    }

    /// Check if stats are stale and should be cleaned up
    pub fn is_stale(&self) -> bool {
        let now_secs = current_timestamp_secs();
        // Use saturating_sub for u64 subtraction
        now_secs.saturating_sub(self.last_attempt_secs) > 300 // 5 minutes
    }

    /// Calculate weighted delay score considering recent history and success
    /// rate
    pub fn get_delay_score(&self) -> f64 {
        if self.delay_history.is_empty() {
            return 9999.0;
        }

        // Simple average of recorded delays.  The previous implementation used
        // a time_weight based on last_attempt_secs, but since delay_history
        // stores only values (not timestamps), every sample shared the same
        // age, making time_weight a constant scalar with no effect on the
        // relative weighting.  A plain average is the correct approach until
        // per-sample timestamps are tracked.
        let sum: f64 = self.delay_history.iter().sum();
        let avg_delay = sum / self.delay_history.len() as f64;

        // Adjust based on success rate
        let success_rate = self.success_rate();
        avg_delay * (2.0 - success_rate) // Higher success rate reduces effective delay
    }

    /// Get recent performance trend
    /// Calculate trend using linear regression for more accurate prediction
    pub fn get_trend(&self) -> i8 {
        if self.delay_history.len() < 3 {
            return 0; // Not enough data
        }

        // Calculate linear regression slope for delay history
        let mut sum_x = 0.0;
        let mut sum_y = 0.0;
        let mut sum_xy = 0.0;
        let mut sum_x2 = 0.0;
        let n = self.delay_history.len() as f64;

        for (i, &y) in self.delay_history.iter().enumerate() {
            let x = i as f64;
            sum_x += x;
            sum_y += y;
            sum_xy += x * y;
            sum_x2 += x * x;
        }

        let slope = (n * sum_xy - sum_x * sum_y) / (n * sum_x2 - sum_x * sum_x);

        // Determine trend based on slope
        if slope < -0.5 {
            1 // Improving: significant negative slope
        } else if slope > 0.5 {
            -1 // Degrading: significant positive slope
        } else {
            0 // Stable
        }
    }

    /// Calculate standard deviation of latency for stability metric
    pub fn latency_stability(&self) -> f64 {
        if self.delay_history.is_empty() {
            return 0.0;
        }

        let mean =
            self.delay_history.iter().sum::<f64>() / self.delay_history.len() as f64;
        let variance = self
            .delay_history
            .iter()
            .map(|&d| (d - mean).powi(2))
            .sum::<f64>()
            / self.delay_history.len() as f64;

        variance.sqrt()
    }
}

impl Default for SiteStats {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_site_stats_success_rate() {
        let mut stats = SiteStats::new();

        stats.add_result(100.0, true);
        stats.add_result(150.0, true);
        stats.add_result(200.0, false);

        assert_eq!(stats.success_rate(), 2.0 / 3.0);
        assert!(stats.get_delay_score() > 0.0);
    }

    #[test]
    fn test_site_stats_delay_score() {
        let mut stats = SiteStats::new();

        stats.add_result(100.0, true);
        stats.add_result(200.0, true);
        stats.add_result(300.0, false); // Should not affect delay average

        // Delay score should be calculated from successful connections only
        let score = stats.get_delay_score();
        assert!(score > 0.0);
        assert!(score < 9999.0); // Should not be the default high value
    }

    #[test]
    fn test_site_stats_trend() {
        let mut stats = SiteStats::new();

        // Add older failures (not added to delay history)
        stats.add_result(100.0, false);
        stats.add_result(100.0, false);

        // Add recent successes with decreasing delays
        stats.add_result(150.0, true); // high delay
        stats.add_result(120.0, true); // medium delay
        stats.add_result(100.0, true); // low delay

        assert_eq!(stats.get_trend(), 1); // Improving
    }
}
