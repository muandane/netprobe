use crate::ipc::{self, CommandSlot, Feed, Status};
use crate::state::{History, Point};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind};
use netd::ipc::{DaemonCommand, DaemonSnapshot, TestState};
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

const TICK: Duration = Duration::from_millis(200);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Activity,
    #[default]
    Graph,
    Health,
}

impl Tab {
    pub const ALL: [Tab; 4] = [Tab::Overview, Tab::Activity, Tab::Graph, Tab::Health];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Overview => "Overview",
            Tab::Activity => "Activity",
            Tab::Graph => "Graph",
            Tab::Health => "Health",
        }
    }

    fn from_key(code: KeyCode) -> Option<Self> {
        match code {
            KeyCode::Char('1') => Some(Tab::Overview),
            KeyCode::Char('2') => Some(Tab::Activity),
            KeyCode::Char('3') => Some(Tab::Graph),
            KeyCode::Char('4') => Some(Tab::Health),
            _ => None,
        }
    }
}

pub struct App {
    pub tab: Tab,
    pub help: bool,
    pub show_canary: bool,
    pub history: History,
    pub status: Status,
    pub exported: Option<String>,
    last_seq: Option<u64>,
    commands: watch::Sender<CommandSlot>,
}

impl App {
    pub fn new(commands: watch::Sender<CommandSlot>) -> Self {
        Self {
            tab: Tab::default(),
            help: false,
            show_canary: true,
            history: History::default(),
            status: Status::default(),
            exported: None,
            last_seq: None,
            commands,
        }
    }

    pub fn snapshot(&self) -> Option<&DaemonSnapshot> {
        self.history.latest().map(|point| &point.snapshot)
    }

    /// Pull the latest feed value into the app. One snapshot is recorded per
    /// daemon sequence number, and a restarted daemon clears old history.
    pub fn poll_feed(&mut self, feed: &watch::Receiver<Feed>, now: Instant) {
        let feed = feed.borrow();
        self.status = feed.status.clone();

        let Some(snapshot) = &feed.snapshot else {
            return;
        };

        if self
            .last_seq
            .is_some_and(|last_seq| snapshot.seq < last_seq)
        {
            self.history.clear();
        }

        if self.last_seq != Some(snapshot.seq) {
            self.last_seq = Some(snapshot.seq);
            self.history.push(Point {
                at: now,
                snapshot: snapshot.clone(),
            });
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> io::Result<bool> {
        if self.help {
            match key.code {
                KeyCode::Char('q') => return Ok(true),
                KeyCode::Char('h') | KeyCode::Esc => self.help = false,
                _ => {}
            }
            return Ok(false);
        }

        match key.code {
            KeyCode::Char('q') => return Ok(true),
            KeyCode::Char('h') => self.help = true,
            KeyCode::Char('r') => self.send(DaemonCommand::Probe),
            KeyCode::Char('c') => {
                self.show_canary = !self.show_canary;
                self.send(DaemonCommand::Canary {
                    enabled: self.show_canary,
                });
            }
            KeyCode::Char('e') => self.export(),
            KeyCode::Char('t') => {
                let running = self
                    .snapshot()
                    .and_then(|snapshot| snapshot.ab.as_ref())
                    .is_some_and(|ab| ab.state == TestState::Running);
                if running {
                    self.send(DaemonCommand::StopTest);
                } else {
                    self.send(DaemonCommand::StartTest {
                        label: "tui".to_string(),
                        duration_secs: 30,
                    });
                }
            }
            KeyCode::Char('d') => {
                let unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let path = std::env::current_dir()
                    .unwrap_or_default()
                    .join(format!("netprobe-diag-{unix}.json"));
                self.send(DaemonCommand::ExportReport {
                    path: path.to_string_lossy().to_string(),
                    redact: true,
                    export_dns_profile: true,
                });
                self.exported = Some(format!("export requested {}", path.display()));
            }
            KeyCode::Esc => self.help = false,
            code => {
                if let Some(tab) = Tab::from_key(code) {
                    self.tab = tab;
                }
            }
        }

        Ok(false)
    }

    fn send(&mut self, command: DaemonCommand) {
        self.commands.send_modify(|slot| {
            slot.seq = slot.seq.wrapping_add(1);
            slot.command = Some(command);
        });
    }

    fn export(&mut self) {
        match export(self) {
            Ok(path) => self.exported = Some(format!("exported {}", path.display())),
            Err(err) => self.exported = Some(format!("export failed: {err}")),
        }
    }
}

fn export(app: &App) -> io::Result<PathBuf> {
    let baseline = app.history.baseline(Instant::now());
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let payload = serde_json::json!({
        "exported_at_unix_s": unix,
        "snapshot": app.snapshot(),
        "baseline_5m": {
            "p50_us": baseline.p50_us,
            "p95_us": baseline.p95_us,
            "jitter_us": baseline.jitter_us,
            "loss_pct": baseline.loss_pct,
        },
        "history_points": app.history.len(),
    });

    let path = std::env::current_dir()?.join(format!("netprobe-{unix}.json"));
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&payload).map_err(io::Error::other)?,
    )?;
    Ok(path)
}

/// Open the dashboard on `endpoint` and block until the user quits.
pub async fn run(endpoint: PathBuf) -> io::Result<()> {
    let (feed_tx, feed_rx) = watch::channel(Feed::default());
    let (command_tx, command_rx) = watch::channel(CommandSlot::default());

    tokio::spawn(ipc::run(endpoint, feed_tx, command_rx));

    let mut terminal = ratatui::init();
    let mut app = App::new(command_tx);
    let result = event_loop(&mut terminal, &mut app, &feed_rx);
    ratatui::restore();
    result
}

fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    app: &mut App,
    feed: &watch::Receiver<Feed>,
) -> io::Result<()> {
    loop {
        app.poll_feed(feed, Instant::now());
        terminal.draw(|frame| crate::ui::draw(frame, app))?;

        if event::poll(TICK)? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press && app.handle_key(key)? {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> (App, watch::Receiver<CommandSlot>) {
        let (tx, rx) = watch::channel(CommandSlot::default());
        (App::new(tx), rx)
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::from(code)
    }

    #[test]
    fn number_keys_switch_tabs_and_q_quits() {
        let (mut app, _commands) = app();
        assert_eq!(app.tab, Tab::Graph);

        for (code, tab) in [
            (KeyCode::Char('1'), Tab::Overview),
            (KeyCode::Char('2'), Tab::Activity),
            (KeyCode::Char('3'), Tab::Graph),
            (KeyCode::Char('4'), Tab::Health),
        ] {
            assert!(!app.handle_key(key(code)).unwrap());
            assert_eq!(app.tab, tab);
        }

        assert!(app.handle_key(key(KeyCode::Char('q'))).unwrap());
    }

    #[test]
    fn r_and_c_emit_commands() {
        let (mut app, commands) = app();

        app.handle_key(key(KeyCode::Char('r'))).unwrap();
        let slot = commands.borrow().clone();
        assert_eq!(slot.seq, 1);
        assert_eq!(slot.command, Some(DaemonCommand::Probe));

        app.handle_key(key(KeyCode::Char('c'))).unwrap();
        let slot = commands.borrow().clone();
        assert_eq!(slot.seq, 2);
        assert_eq!(slot.command, Some(DaemonCommand::Canary { enabled: false }));
        assert!(!app.show_canary);
    }

    #[test]
    fn t_starts_and_stops_a_test() {
        let (mut app, commands) = app();

        app.handle_key(key(KeyCode::Char('t'))).unwrap();
        assert!(matches!(
            commands.borrow().command,
            Some(DaemonCommand::StartTest { .. })
        ));

        app.history.push(Point {
            at: Instant::now(),
            snapshot: DaemonSnapshot {
                ab: Some(netd::ipc::TestStatus {
                    state: TestState::Running,
                    ..Default::default()
                }),
                ..Default::default()
            },
        });
        app.handle_key(key(KeyCode::Char('t'))).unwrap();
        assert_eq!(commands.borrow().command, Some(DaemonCommand::StopTest));
    }

    #[test]
    fn d_requests_a_redacted_export() {
        let (mut app, commands) = app();

        app.handle_key(key(KeyCode::Char('d'))).unwrap();
        match commands.borrow().command.clone() {
            Some(DaemonCommand::ExportReport {
                path,
                redact,
                export_dns_profile,
            }) => {
                assert!(redact);
                assert!(export_dns_profile);
                assert!(path.ends_with(".json"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(app
            .exported
            .as_deref()
            .unwrap()
            .starts_with("export requested"));
    }

    #[test]
    fn help_opens_and_closes() {
        let (mut app, _commands) = app();

        app.handle_key(key(KeyCode::Char('h'))).unwrap();
        assert!(app.help);
        app.handle_key(key(KeyCode::Esc)).unwrap();
        assert!(!app.help);
    }

    #[test]
    fn poll_feed_records_one_point_per_seq_and_clears_on_restart() {
        let (feed_tx, feed_rx) = watch::channel(Feed::default());
        let (mut app, _commands) = app();
        let now = Instant::now();

        feed_tx.send_modify(|feed| {
            feed.snapshot = Some(DaemonSnapshot {
                seq: 5,
                ..Default::default()
            })
        });
        app.poll_feed(&feed_rx, now);
        app.poll_feed(&feed_rx, now);
        assert_eq!(app.history.len(), 1, "duplicate seq was recorded twice");

        feed_tx.send_modify(|feed| {
            feed.snapshot = Some(DaemonSnapshot {
                seq: 6,
                ..Default::default()
            })
        });
        app.poll_feed(&feed_rx, now);
        assert_eq!(app.history.len(), 2);

        feed_tx.send_modify(|feed| {
            feed.snapshot = Some(DaemonSnapshot {
                seq: 0,
                ..Default::default()
            })
        });
        app.poll_feed(&feed_rx, now);
        assert_eq!(app.history.len(), 1, "restart did not clear old history");
    }
}
