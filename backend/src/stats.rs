//! Aggregations over decrypted entries. Data volume is tiny (one row per day),
//! so this runs in memory after decryption — nothing is aggregated in SQL.

use std::collections::{BTreeMap, HashSet};

use chrono::{Duration, NaiveDate};
use serde::Serialize;

use crate::entries::{Entry, Sentiment};

#[derive(Serialize, Default, Debug)]
pub struct Averages {
    pub mood: Option<f64>,
    pub happiness: Option<f64>,
    pub stress: Option<f64>,
    pub energy: Option<f64>,
    pub anxiety: Option<f64>,
    pub sleep_hours: Option<f64>,
    pub sleep_quality: Option<f64>,
}

#[derive(Serialize, Debug)]
pub struct TagStat {
    pub name: String,
    pub count: usize,
    /// Average mood on days with this tag.
    pub avg_mood: f64,
    /// Difference vs. the average mood on days without it.
    pub mood_delta: Option<f64>,
}

#[derive(Serialize, Debug)]
pub struct DayRef {
    pub date: String,
    pub mood: u8,
}

#[derive(Serialize, Debug)]
pub struct Moment {
    pub date: String,
    pub text: String,
    pub sentiment: Option<Sentiment>,
}

#[derive(Serialize, Debug)]
pub struct Weekday {
    pub weekday: &'static str,
    pub avg_mood: Option<f64>,
    pub count: usize,
}

#[derive(Serialize, Debug)]
pub struct Summary {
    pub from: String,
    pub to: String,
    pub days_in_range: i64,
    pub entries_logged: usize,
    pub averages: Averages,
    /// Average of the second half of the range minus the first half.
    pub mood_trend: Option<f64>,
    pub mood_distribution: [usize; 5],
    pub best_days: Vec<DayRef>,
    pub toughest_days: Vec<DayRef>,
    pub emotions: Vec<TagStat>,
    pub activities: Vec<TagStat>,
    pub by_weekday: Vec<Weekday>,
    pub highlights: Vec<Moment>,
    pub gratitude: Vec<Moment>,
    pub current_streak: usize,
    pub longest_streak: usize,
    pub total_entries: usize,
}

fn avg<I: Iterator<Item = f64>>(it: I) -> Option<f64> {
    let (sum, n) = it.fold((0.0, 0usize), |(s, n), v| (s + v, n + 1));
    (n > 0).then(|| round2(sum / n as f64))
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn tag_stats(entries: &[Entry], pick: impl Fn(&Entry) -> &Vec<String>) -> Vec<TagStat> {
    let mut map: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    for e in entries {
        for t in pick(e) {
            map.entry(t.as_str()).or_default().push(e.data.mood as f64);
        }
    }
    let mut out: Vec<TagStat> = map
        .into_iter()
        .map(|(name, moods)| {
            let without = avg(entries
                .iter()
                .filter(|e| !pick(e).iter().any(|t| t == name))
                .map(|e| e.data.mood as f64));
            let with = avg(moods.iter().copied()).unwrap_or_default();
            TagStat {
                name: name.to_string(),
                count: moods.len(),
                avg_mood: with,
                mood_delta: without.map(|w| round2(with - w)),
            }
        })
        .collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then(a.name.cmp(&b.name)));
    out
}

/// `days` is every logged date (sorted ascending), used for streaks.
pub fn streaks(days: &[String], today: NaiveDate) -> (usize, usize) {
    let set: HashSet<NaiveDate> = days.iter().filter_map(|d| d.parse().ok()).collect();
    let mut sorted: Vec<NaiveDate> = set.iter().copied().collect();
    sorted.sort();

    let mut longest = 0;
    let mut run = 0;
    let mut prev: Option<NaiveDate> = None;
    for d in &sorted {
        run = match prev {
            Some(p) if *d - p == Duration::days(1) => run + 1,
            _ => 1,
        };
        longest = longest.max(run);
        prev = Some(*d);
    }

    // Current streak may end today or yesterday (today's entry not written yet).
    let mut cursor = if set.contains(&today) {
        today
    } else {
        today - Duration::days(1)
    };
    let mut current = 0;
    while set.contains(&cursor) {
        current += 1;
        cursor -= Duration::days(1);
    }
    (current, longest)
}

pub fn summarize(
    entries: &[Entry],
    from: NaiveDate,
    to: NaiveDate,
    all_days: &[String],
    today: NaiveDate,
) -> Summary {
    let f = |sel: fn(&Entry) -> Option<u8>| avg(entries.iter().filter_map(sel).map(f64::from));
    let averages = Averages {
        mood: avg(entries.iter().map(|e| e.data.mood as f64)),
        happiness: f(|e| e.data.happiness),
        stress: f(|e| e.data.stress),
        energy: f(|e| e.data.energy),
        anxiety: f(|e| e.data.anxiety),
        sleep_hours: avg(entries
            .iter()
            .filter_map(|e| e.data.sleep_hours)
            .map(f64::from)),
        sleep_quality: f(|e| e.data.sleep_quality),
    };

    let mid = from + Duration::days((to - from).num_days() / 2);
    let first = avg(entries
        .iter()
        .filter(|e| e.date.as_str() <= mid.to_string().as_str())
        .map(|e| e.data.mood as f64));
    let second = avg(entries
        .iter()
        .filter(|e| e.date.as_str() > mid.to_string().as_str())
        .map(|e| e.data.mood as f64));
    let mood_trend = match (first, second) {
        (Some(a), Some(b)) => Some(round2(b - a)),
        _ => None,
    };

    let mut dist = [0usize; 5];
    for e in entries {
        dist[(e.data.mood.clamp(1, 5) - 1) as usize] += 1;
    }

    let mut by_mood: Vec<&Entry> = entries.iter().collect();
    by_mood.sort_by(|a, b| b.data.mood.cmp(&a.data.mood).then(b.date.cmp(&a.date)));
    let best_days = by_mood
        .iter()
        .filter(|e| e.data.mood >= 4)
        .take(5)
        .map(|e| DayRef {
            date: e.date.clone(),
            mood: e.data.mood,
        })
        .collect();
    let toughest_days = by_mood
        .iter()
        .rev()
        .filter(|e| e.data.mood <= 2)
        .take(5)
        .map(|e| DayRef {
            date: e.date.clone(),
            mood: e.data.mood,
        })
        .collect();

    const NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let by_weekday = (0..7)
        .map(|i| {
            let moods: Vec<f64> = entries
                .iter()
                .filter(|e| {
                    e.date
                        .parse::<NaiveDate>()
                        .map(|d| chrono::Datelike::weekday(&d).num_days_from_monday() == i)
                        .unwrap_or(false)
                })
                .map(|e| e.data.mood as f64)
                .collect();
            Weekday {
                weekday: NAMES[i as usize],
                avg_mood: avg(moods.iter().copied()),
                count: moods.len(),
            }
        })
        .collect();

    let highlights = entries
        .iter()
        .rev()
        .filter_map(|e| {
            e.data.highlight.as_ref().map(|t| Moment {
                date: e.date.clone(),
                text: t.clone(),
                sentiment: e.data.highlight_sentiment.clone(),
            })
        })
        .take(20)
        .collect();
    let gratitude = entries
        .iter()
        .rev()
        .filter_map(|e| {
            e.data.gratitude.as_ref().map(|t| Moment {
                date: e.date.clone(),
                text: t.clone(),
                sentiment: None,
            })
        })
        .take(20)
        .collect();

    let (current_streak, longest_streak) = streaks(all_days, today);

    Summary {
        from: from.to_string(),
        to: to.to_string(),
        days_in_range: (to - from).num_days() + 1,
        entries_logged: entries.len(),
        averages,
        mood_trend,
        mood_distribution: dist,
        best_days,
        toughest_days,
        emotions: tag_stats(entries, |e| &e.data.emotions),
        activities: tag_stats(entries, |e| &e.data.activities),
        by_weekday,
        highlights,
        gratitude,
        current_streak,
        longest_streak,
        total_entries: all_days.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> NaiveDate {
        s.parse().unwrap()
    }

    #[test]
    fn streak_counts() {
        let days: Vec<String> = [
            "2026-01-01",
            "2026-01-02",
            "2026-01-03",
            "2026-01-05",
            "2026-01-06",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(streaks(&days, d("2026-01-06")), (2, 3));
        assert_eq!(streaks(&days, d("2026-01-07")), (2, 3)); // today not logged yet
        assert_eq!(streaks(&days, d("2026-01-08")), (0, 3));
    }
}
