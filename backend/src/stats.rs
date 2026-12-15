//! Aggregations over decrypted entries. Data volume is tiny (one row per day),
//! so this runs in memory after decryption — nothing is aggregated in SQL.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::Serialize;

use crate::{
    day::Day,
    entries::{Entry, Event, Feel, Kind, Sentiment},
};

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
    /// Days with this tag, on the day itself or on any of its events.
    pub count: usize,
    /// Average mood on days with this tag, if any of them has a mood.
    pub avg_mood: Option<f64>,
    /// Difference vs. the average mood on days without it.
    pub mood_delta: Option<f64>,
}

#[derive(Clone, Serialize, Debug)]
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
pub struct DatedEvent {
    pub date: String,
    #[serde(flatten)]
    pub event: Event,
}

/// How many notes of each kind, and how the things that happened felt (old
/// highlights included: the app always called a neutral one "mixed").
#[derive(Serialize, Debug, Default)]
pub struct EventCounts {
    pub events: usize,
    pub journal_notes: usize,
    pub feelings: usize,
    pub good: usize,
    pub mixed: usize,
    pub bad: usize,
}

#[derive(Serialize, Debug)]
pub struct Weekday {
    pub weekday: &'static str,
    pub avg_mood: Option<f64>,
    /// Days with a mood.
    pub count: usize,
}

#[derive(Serialize, Debug)]
pub struct Summary {
    pub from: String,
    pub to: String,
    pub days_in_range: i64,
    /// Days with anything recorded.
    pub entries_logged: usize,
    /// Of those, days with an overall mood: what the mood numbers count.
    pub days_with_mood: usize,
    pub averages: Averages,
    /// Average of the second half of the range minus the first half.
    pub mood_trend: Option<f64>,
    pub mood_distribution: [usize; 5],
    pub best_days: Vec<DayRef>,
    pub toughest_days: Vec<DayRef>,
    pub emotions: Vec<TagStat>,
    pub activities: Vec<TagStat>,
    pub by_weekday: Vec<Weekday>,
    pub event_counts: EventCounts,
    /// What happened, newest first, at most [`MAX_EVENTS`].
    pub events: Vec<DatedEvent>,
    pub highlights: Vec<Moment>,
    pub gratitude: Vec<Moment>,
    pub current_streak: usize,
    pub longest_streak: usize,
    pub total_entries: usize,
}

/// Events listed in a summary.
const MAX_EVENTS: usize = 30;

fn mood(e: &Entry) -> Option<f64> {
    e.data.mood.map(f64::from)
}

/// A day's tags, its events' included, each once.
fn day_tags<'a>(
    e: &'a Entry,
    day: fn(&'a Entry) -> &'a Vec<String>,
    event: fn(&'a Event) -> &'a Vec<String>,
) -> BTreeSet<&'a str> {
    day(e)
        .iter()
        .chain(e.data.events.iter().flat_map(event))
        .map(String::as_str)
        .collect()
}

fn event_counts(entries: &[Entry]) -> EventCounts {
    let mut c = EventCounts::default();
    for e in entries {
        match e.data.highlight_sentiment {
            Some(Sentiment::Positive) => c.good += 1,
            Some(Sentiment::Neutral) => c.mixed += 1,
            Some(Sentiment::Negative) => c.bad += 1,
            None => {}
        }
        for ev in &e.data.events {
            match ev.kind {
                Kind::Event => c.events += 1,
                Kind::Journal => c.journal_notes += 1,
                Kind::Feeling => c.feelings += 1,
            }
            match ev.sentiment {
                Some(Feel::Good) => c.good += 1,
                Some(Feel::Mixed) => c.mixed += 1,
                Some(Feel::Bad) => c.bad += 1,
                None => {}
            }
        }
    }
    c
}

fn avg<I: Iterator<Item = f64>>(it: I) -> Option<f64> {
    let (sum, n) = it.fold((0.0, 0usize), |(s, n), v| (s + v, n + 1));
    (n > 0).then(|| round2(sum / n as f64))
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn tag_stats(days: &[(Option<f64>, BTreeSet<&str>)]) -> Vec<TagStat> {
    let mut map: BTreeMap<&str, (usize, Vec<f64>)> = BTreeMap::new();
    for (mood, tags) in days {
        for t in tags {
            let (count, moods) = map.entry(t).or_default();
            *count += 1;
            moods.extend(mood);
        }
    }
    let mut out: Vec<TagStat> = map
        .into_iter()
        .map(|(name, (count, moods))| {
            let with = avg(moods.into_iter());
            let without = avg(days
                .iter()
                .filter(|(_, tags)| !tags.contains(name))
                .filter_map(|(mood, _)| *mood));
            TagStat {
                name: name.to_string(),
                count,
                avg_mood: with,
                mood_delta: with.zip(without).map(|(a, b)| round2(a - b)),
            }
        })
        .collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then(a.name.cmp(&b.name)));
    out
}

/// `days` is every logged date (sorted ascending), used for streaks.
pub fn streaks(days: &[String], today: Day) -> (usize, usize) {
    let set: HashSet<Day> = days.iter().filter_map(|d| d.parse().ok()).collect();
    let mut sorted: Vec<Day> = set.iter().copied().collect();
    sorted.sort();

    let mut longest = 0;
    let mut run = 0;
    let mut prev: Option<Day> = None;
    for d in &sorted {
        run = match prev {
            Some(p) if d.days_since(p) == 1 => run + 1,
            _ => 1,
        };
        longest = longest.max(run);
        prev = Some(*d);
    }

    // Current streak may end today or yesterday (today's entry not written yet).
    let mut cursor = if set.contains(&today) {
        today
    } else {
        today.minus_days(1)
    };
    let mut current = 0;
    while set.contains(&cursor) {
        current += 1;
        cursor = cursor.minus_days(1);
    }
    (current, longest)
}

pub fn summarize(
    entries: &[Entry],
    from: Day,
    to: Day,
    all_days: &[String],
    today: Day,
) -> Summary {
    let f = |sel: fn(&Entry) -> Option<u8>| avg(entries.iter().filter_map(sel).map(f64::from));
    let averages = Averages {
        mood: avg(entries.iter().filter_map(mood)),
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

    let mid = from.plus_days(to.days_since(from) / 2);
    let first = avg(entries
        .iter()
        .filter(|e| e.date.as_str() <= mid.to_string().as_str())
        .filter_map(mood));
    let second = avg(entries
        .iter()
        .filter(|e| e.date.as_str() > mid.to_string().as_str())
        .filter_map(mood));
    let mood_trend = match (first, second) {
        (Some(a), Some(b)) => Some(round2(b - a)),
        _ => None,
    };

    let mut dist = [0usize; 5];
    let mut by_mood: Vec<DayRef> = entries
        .iter()
        .filter_map(|e| {
            e.data.mood.map(|mood| DayRef {
                date: e.date.clone(),
                mood,
            })
        })
        .collect();
    for d in &by_mood {
        dist[usize::from(d.mood.clamp(1, 5) - 1)] += 1;
    }
    by_mood.sort_by(|a, b| b.mood.cmp(&a.mood).then(b.date.cmp(&a.date)));
    let best_days = by_mood
        .iter()
        .filter(|d| d.mood >= 4)
        .take(5)
        .cloned()
        .collect();
    let toughest_days = by_mood
        .iter()
        .rev()
        .filter(|d| d.mood <= 2)
        .take(5)
        .cloned()
        .collect();

    const NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let by_weekday = (0..7)
        .map(|i| {
            let moods: Vec<f64> = entries
                .iter()
                .filter(|e| {
                    e.date
                        .parse::<Day>()
                        .map(|d| u32::from(d.weekday_from_monday()) == i)
                        .unwrap_or(false)
                })
                .filter_map(mood)
                .collect();
            Weekday {
                weekday: NAMES[i as usize],
                avg_mood: avg(moods.iter().copied()),
                count: moods.len(),
            }
        })
        .collect();

    let events = entries
        .iter()
        .rev()
        .flat_map(|e| {
            e.data
                .events
                .iter()
                .rev()
                .filter(|ev| ev.kind == Kind::Event)
                .map(|ev| DatedEvent {
                    date: e.date.clone(),
                    event: ev.clone(),
                })
        })
        .take(MAX_EVENTS)
        .collect();
    let tags = |day: fn(&Entry) -> &Vec<String>, event: fn(&Event) -> &Vec<String>| {
        let days: Vec<_> = entries
            .iter()
            .map(|e| (mood(e), day_tags(e, day, event)))
            .collect();
        tag_stats(&days)
    };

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
        days_in_range: to.days_since(from) + 1,
        entries_logged: entries.len(),
        days_with_mood: by_mood.len(),
        averages,
        mood_trend,
        mood_distribution: dist,
        best_days,
        toughest_days,
        emotions: tags(|e| &e.data.emotions, |ev| &ev.emotions),
        activities: tags(|e| &e.data.activities, |ev| &ev.activities),
        by_weekday,
        event_counts: event_counts(entries),
        events,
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

    fn d(s: &str) -> Day {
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
