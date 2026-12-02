//! Bringing the window to the front with an XDG activation token.
//!
//! On Wayland a launcher hands the app it starts a token in `XDG_ACTIVATION_TOKEN` and shows a
//! busy cursor until a window is activated with it. iced has no way to use one, so Hotaru joins
//! the window's own Wayland connection and asks the compositor itself. Another Hotaru passes its
//! token on over D-Bus.

use std::sync::{Mutex, PoisonError};

use iced::window::raw_window_handle::{RawDisplayHandle, RawWindowHandle};
use wayland_client::backend::{Backend, ObjectId};
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle, delegate_noop};
use wayland_protocols::xdg::activation::v1::client::xdg_activation_v1::XdgActivationV1;

/// The variable a launcher puts the token in.
const ENV: &str = "XDG_ACTIVATION_TOKEN";

/// The token this Hotaru was started with, if any.
pub fn from_env() -> Option<String> {
    std::env::var(ENV).ok().filter(|token| !token.is_empty())
}

/// Asks the compositor to bring `window` to the front with `token`. False when it cannot be
/// asked: not on Wayland, or without the activation protocol.
pub fn activate(window: &dyn iced::window::Window, token: &str) -> bool {
    request(window, token)
        .inspect_err(|error| tracing::debug!(%error, "cannot activate the window with a token"))
        .is_ok()
}

struct State;

impl Dispatch<WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &WlRegistry,
        _: <WlRegistry as Proxy>::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

delegate_noop!(State: ignore XdgActivationV1);

/// The compositor's activation protocol, bound on a joined display.
struct Joined {
    display: usize,
    connection: Connection,
    activation: XdgActivationV1,
    _queue: EventQueue<State>,
}

impl Joined {
    fn new(display: usize) -> Result<Self, String> {
        let connection = join(display);
        let (globals, queue) =
            registry_queue_init::<State>(&connection).map_err(|error| error.to_string())?;
        let activation = globals
            .bind(&queue.handle(), 1..=1, ())
            .map_err(|error| error.to_string())?;
        Ok(Self {
            display,
            connection,
            activation,
            _queue: queue,
        })
    }
}

/// Joined once, on the first activation, and kept for the next.
static JOINED: Mutex<Option<Joined>> = Mutex::new(None);

fn request(window: &dyn iced::window::Window, token: &str) -> Result<(), String> {
    let display = display(window).ok_or("not on Wayland")?;
    let mut kept = JOINED.lock().unwrap_or_else(PoisonError::into_inner);
    let joined = match kept.take() {
        Some(joined) if joined.display == display => joined,
        _ => Joined::new(display)?,
    };
    let surface = surface(window, &joined.connection)?;
    joined.activation.activate(token.to_owned(), &surface);
    joined
        .connection
        .flush()
        .map_err(|error| error.to_string())?;
    *kept = Some(joined);
    Ok(())
}

/// The Wayland display of `window`, as an address so it can be kept across calls.
fn display(window: &dyn iced::window::Window) -> Option<usize> {
    match window.display_handle().ok()?.as_raw() {
        RawDisplayHandle::Wayland(handle) => Some(handle.display.as_ptr().expose_provenance()),
        _ => None,
    }
}

/// A connection on `display`, an address from [`display`], with event queues of its own.
#[expect(
    unsafe_code,
    reason = "the display is reached only through a window of this app, and winit holds it"
)]
fn join(display: usize) -> Connection {
    let display = std::ptr::with_exposed_provenance_mut(display);
    // SAFETY: `display` is the wl_display of a window of this app, which winit keeps until the
    // app exits; wayland-client keeps a queue of its own on it.
    Connection::from_backend(unsafe { Backend::from_foreign_display(display) })
}

/// The `wl_surface` of `window` on `connection`, which must be joined to the window's display.
#[expect(
    unsafe_code,
    reason = "the surface is reached only through its window, which holds it"
)]
fn surface(
    window: &dyn iced::window::Window,
    connection: &Connection,
) -> Result<WlSurface, String> {
    let RawWindowHandle::Wayland(handle) = window
        .window_handle()
        .map_err(|error| error.to_string())?
        .as_raw()
    else {
        return Err("not on Wayland".to_owned());
    };
    // SAFETY: `handle.surface` is the `wl_surface` of `window`, open while this runs, and a proxy
    // on the display `connection` was joined to.
    let id = unsafe { ObjectId::from_ptr(WlSurface::interface(), handle.surface.as_ptr().cast()) }
        .map_err(|error| error.to_string())?;
    WlSurface::from_id(connection, id).map_err(|error| error.to_string())
}
