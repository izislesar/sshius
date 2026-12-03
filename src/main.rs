//! SSHius desktop application.

use iced::widget::text;
use iced::{Element, Size};
use sshius::logging;

fn main() -> iced::Result {
    let log_path = logging::init();
    match log_path.as_deref() {
        Some(path) => log::info!("SSHius starting; logging to {}", path.display()),
        None => log::info!("SSHius starting; file logging unavailable, using stderr"),
    }

    iced::application(App::default, App::update, App::view)
        .title("SSHius")
        .theme(|_state: &App| iced::Theme::Dark)
        .window_size(Size::new(1200.0, 800.0))
        .run()
}

#[derive(Debug, Default)]
struct App;

#[derive(Debug, Clone)]
enum Message {}

impl App {
    fn update(&mut self, _message: Message) {}

    fn view(&self) -> Element<'_, Message> {
        text("SSHius").into()
    }
}
