#[macro_export]
/// Do not use, internal use only
macro_rules! _rbtl_structs_impl {
    ( $([$name:ident, $struct:ty] $(,)* )* ) => {
        $crate::paste::paste! {

            /// The struct to listen to new connections, basically what the "server" uses.
            ///
            /// Sync mode: if you don't call "process" regularly,
            #[derive(Debug)]
            pub struct RBTLListener {
                $(pub [<$name:snake>] : Option< $struct > ,)*
            }

            #[derive(Debug, Clone, Default)]
            pub struct RBTLSendOptions {
                $(pub [<$name:snake>] : <$struct as $crate::Server>::SendOptions ,)*
            }

            /// a ConnectInfo that can only be serialized, craeted by the server and meant to be sent to clients
            #[derive(Clone, Debug)]
            pub struct RBTLConnectInfo {
                $(pub [<$name:snake>] : Result<<$struct as $crate::Server>::ConnectInfo, <$struct as $crate::Server>::StateError> ,)*
            }

            /// a ConnectInfo that is meant to be used by a client, that can only be deserialized, using the same
            /// payload as ConnectInfo's ser payload
            #[derive(Clone, Debug)]
            pub struct RBTLClientConnectInfo {
                $(pub [<$name:snake>] : Option<<$struct as $crate::Server>::ConnectInfo> ,)*
                pub unknown: Vec<(u8, Box<[u8]>)>,
            }

            impl From<&RBTLConnectInfo> for RBTLClientConnectInfo {
                fn from(v: &RBTLConnectInfo) -> Self {
                    Self {
                        $( [<$name:snake>]: v.[<$name:snake>].as_ref().ok().cloned(), )*
                        unknown: vec![]
                    }
                }
            }

            impl RBTLClientConnectInfo {
                pub fn num_available(&self) -> usize {
                    0
                    $( + if self.[<$name:snake>].is_none() { 0 } else { 1 } )*
                }
            }

            /// a ConnectInfo that can only be serialized
            #[derive(Default)]
            pub struct RBTLConnectOptions {
                $(pub [<$name:snake>] : <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::ConnectOptions ,)*
            }

            #[derive(Clone, Debug, Default)]
            pub struct RBTLServConfig {
                $(pub [<$name:snake>] : <$struct as $crate::Server>::ServerConfig,)*
            }

            pub struct RBTLServCreateParams {
                $(pub [<$name:snake>] : Option<<$struct as $crate::Server>::CreateParams>,)*
            }

            pub struct RBTLServStem<'a> {
                $(pub [<$name:snake>] : Option<<$struct as $crate::Server>::Stem<'a>>,)*
            }

            pub struct RBTLClientStem<'a> {
                $(pub [<$name:snake>] : Option<<<$struct as $crate::Server>::ConnectingClient as $crate::Client>::Stem<'a>>,)*
            }

            #[derive(Clone, Debug)]
            pub struct RBTLClientConfig {
                $(pub [<$name:snake>] : <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::ClientConfig,)*
            }

            #[derive(Clone, Debug)]
            pub enum RBTLClientConfigSingle {
                $( $name(<<$struct as $crate::Server>::ConnectingClient as $crate::Client>::ClientConfig ),)*
            }

            #[derive()]
            pub enum RBTLClientBuilder {
                $( $name(
                    <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::CreateParams,
                    <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::ConnectOptions
                ),)*
            }

            struct RBTLConnectorInner {
                pub connect_info: RBTLClientConnectInfo,
                pub options: RBTLConnectOptions,
                $(pub [<$name:snake _done>]: bool,)*
            }

            /// A struct to help you connect to a remote.
            ///
            /// Will try all the possible ways to connect to this remote, and if none of them are available
            /// it will output an error
            pub struct RBTLConnector {
                client: Option<RBTLClient>,
                inner: RBTLConnectorInner,
            }


            impl RBTLConnectorInner {
                pub (self) fn curr_kind(&self) -> Option<RBTLProtocolKind> {
                    $(if !self.[<$name:snake _done>] {
                        return Some(RBTLProtocolKind::$name)
                    })*
                    None
                }

                fn next<'a>(&mut self, stem: &'a RBTLClientStem<'a>) -> Option<RBTLClient> {
                    $(
                    if !self.[<$name:snake _done>] {
                        if let (Some(stem), Some(conn_info)) = (&stem.[<$name:snake>], &self.connect_info.[<$name:snake>]) {
                            $crate::log::info!(
                                target: "rbtl_macr",
                                "trying to connect through protocol {}: {:?}",
                                <$struct as $crate::Server>::RBTL_PROTOCOL_NAME,
                                conn_info
                            );
                            let client = <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::from_connect_info(
                                stem,
                                conn_info.clone(),
                                std::mem::take(&mut self.options.[<$name:snake>])
                            );
                            match client {
                                Ok(client) => return Some(RBTLClient::$name(client)),
                                Err(e) => {
                                    $crate::log::error!(
                                        target: "rbtl_macr",
                                        "protocol {} had initialization error: {}",
                                        <$struct as $crate::Server>::RBTL_PROTOCOL_NAME,
                                        e
                                    );
                                }
                            }
                        } else {
                            $crate::log::info!(
                                target: "rbtl_macr",
                                "protocol {} not provided in received connect_info",
                                <$struct as $crate::Server>::RBTL_PROTOCOL_NAME
                            )
                        }
                        self.set_done();
                    };
                    )*
                    None
                }

                fn set_done(&mut self) {
                    $(if !self.[<$name:snake _done>] {
                        self.[<$name:snake _done>] = true;
                        return;
                    })*
                }
            }

            impl RBTLConnector {
                pub fn new<'a>(stem: &'a RBTLClientStem<'a>, cli_connect_info: RBTLClientConnectInfo, options: RBTLConnectOptions) -> Result<Self, $crate::Error> {
                    let mut inner = RBTLConnectorInner {
                        connect_info: cli_connect_info,
                        options,
                        $([<$name:snake _done>]: false,)*
                    };
                    match inner.next(stem) {
                        Some(client) => Ok(Self { inner, client: Some(client) }),
                        None => {
                            let err = $crate::Error::new(
                                format!("no rbtl protocols are both available and compatible to connect"
                            ));
                            Err(err)
                        }
                    }
                }

                /// Does all the processing and tries to connect with any protocol available in the connector.
                ///
                /// You should loop this call regularly until it returns Some; if the inner result is Ok,
                /// you can then discard this and use the connected client. If the inner result is Err, the
                /// client couldn't connect no matter the protocol, and the connection is impossible.
                pub fn attempt_connect<'a> (&mut self, stem: &'a RBTLClientStem<'a>) -> Option<Result<RBTLClient, $crate::Error>> {
                    let Some(client) = &mut self.client else {
                        let n = self.inner.connect_info.num_available();
                        let err = $crate::Error::new(format!("failed to connect through any of the {} protocols", n));
                        return Some(Err(err));
                    };
                    let _r = client.process();
                    let status = client.status();
                    let err_msg = match status {
                        $crate::rbtl_core::Status::Connecting => return None,
                        $crate::rbtl_core::Status::Ok => return self.client.take().map(|c| Ok(c)),
                        $crate::rbtl_core::Status::Timeout => {
                            format!("timeout")
                        },
                        $crate::rbtl_core::Status::Ended { .. } => {
                            format!("connection refused")
                        },
                        $crate::rbtl_core::Status::Error(err) => {
                            format!("connection error: {}", err)
                        }
                    };
                    if let Some(kind) = self.inner.curr_kind() {
                        $crate::log::warn!(target: "rbtl_macr", "failed to connect through protocol {}, trying next one. (err = {})",
                            kind.rbtl_protocol_name(),
                            err_msg
                        );
                    }
                    // if we get an error set the protocol as done and go to the next client
                    self.inner.set_done();
                    self.client = self.inner.next(stem);
                    self.attempt_connect(stem)
                }
            }
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum RBTLProtocolKind {
            $($name,)*
        }

        /// A Client, e.g. connected to a server which we don't own
        ///
        /// Basically unique, unless we are connected to multiple servers
        #[derive(Debug)]
        pub enum RBTLClient {
            $( $name(<$struct as $crate::Server>::ConnectingClient), )*
        }

        #[derive(Clone, Debug, Hash, PartialEq, Eq)]
        pub enum RBTLKey {
            $( $name(<$struct as $crate::Server>::Key) ,)*
        }

        impl std::fmt::Display for RBTLKey {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
                match self {
                    $( RBTLKey::$name(k) => {
                        write!(f, "{}:{:?}", <$struct as $crate::Server>::RBTL_PROTOCOL_NAME, k)
                    }),*
                }
            }
        }

        #[derive(Clone, Debug, Hash, PartialOrd, Ord, PartialEq, Eq)]
        pub enum RBTLMessageId {
            $( $name(<$struct as $crate::Server>::MessageId) ,)*
        }

        /// A Server Client, e.g. represents the connection to a specific client (them) from a server (us)
        /// 
        /// Basically a server holds multiple of those
        pub enum RBTLServClient<'a> {
            $( $name(&'a <$struct as $crate::Server>::ServClient), )*
        }

        /// A mutable Server Client, e.g. represents the connection to a specific client (them) from a server (us)
        ///
        /// Basically a server holds multiple of those
        pub enum RBTLServClientMut<'a> {
            $( $name(&'a mut <$struct as $crate::Server>::ServClient), )*
        }

        impl<'a> RBTLServClientMut<'a> {
            fn unmut<'b>(&'b self) -> RBTLServClient<'b> where 'a: 'b {
                match self {
                    $( RBTLServClientMut::$name(s) => RBTLServClient::$name(s) ,)*
                }
            }
        }

        $crate::paste::paste! {
            /// A Client structure.
            ///
            /// You should probably create it from RBTLConnector, but you can also create it from `new`
            /// 
            /// Sync version. You need to call "process" regularly otherwise the server will not know your messages
            /// have arrived, and you won't be able to send new ones.
            impl RBTLClient {
                pub fn new<'a>(b: RBTLClientBuilder, stem: &'a RBTLClientStem<'a>) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
                    match b {
                        $( RBTLClientBuilder::$name(init, options) => {
                            if let Some(stem) = &stem.[<$name:snake>] {
                                let c = <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::new(stem, init, options)?;
                                Ok(RBTLClient::$name(c))
                            } else {
                                Err(Box::new($crate::Error::new("stem not available")))
                            }
                        } ,)*
                    }
                }
                
                pub fn status(&self) -> $crate::rbtl_core::Status {
                    match self {
                        $( Self::$name(client) => {
                            <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::status(client)
                        } ,)*
                    }
                }

                pub fn set_config(&mut self, config: RBTLClientConfig) {
                    match self {
                        $( Self::$name(client) => {
                            <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::set_config(
                                client,
                                config.[<$name:snake>]
                            )
                        } ,)*
                    }
                }

                pub fn get_config(&mut self) -> RBTLClientConfigSingle {
                    match self {
                        $( Self::$name(client) => {
                            let config = <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::get_config(
                                client
                            );
                            RBTLClientConfigSingle::$name(config)
                        } ,)*
                    }
                }

                pub fn kind(&self) -> RBTLProtocolKind {
                    match self {
                        $( Self::$name(_) => RBTLProtocolKind::$name, )*
                    }
                }

                /// Should be called every loop before reading or sending any messages
                pub fn process(&mut self) {
                    match self {
                        $( Self::$name(client) => {
                            <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::process(client)
                        } ,)*
                    }
                }
            
                /// Should be called every loop *after* reading or sending any messages
                pub fn post_process(&mut self) {
                    match self {
                        $( Self::$name(client) => {
                            <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::post_process(client)
                        } ,)*
                    }
                }

                pub fn drain_events<'a>(&'a mut self) -> Box<dyn Iterator<Item=$crate::rbtl_core::Event> + 'a> {
                    match self {
                        $( Self::$name(client) => {
                            Box::new(<<$struct as $crate::Server>::ConnectingClient as $crate::Client>::drain_events(client))
                        } ,)*
                    }
                }

                pub fn next_event(&mut self) -> Option<$crate::rbtl_core::Event> {
                    match self {
                        $( Self::$name(client) => {
                            <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::next_event(client)
                        } ,)*
                    }
                }

                pub fn end(&mut self) {
                    match self {
                        $( Self::$name(client) => {
                            <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::end(client)
                        } ,)*
                    }
                }

                pub fn is_msg_received(&self, msg_id: &RBTLMessageId) -> Result<bool, ()> {
                    match (self, msg_id) {
                        $( (Self::$name(client), RBTLMessageId::$name(id)) => {
                            <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::is_msg_received(client, id)
                        },)*
                        _ => Err(())
                    }
                }

                pub fn ping(&self, seconds: f32) -> Option<f32> {
                    match self {
                        $( Self::$name(client) => {
                            <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::ping(client, seconds)
                        },)*
                    }
                }

                pub fn send<B>(&mut self, bytes: B, send_options: RBTLSendOptions) -> Result<RBTLMessageId, Box<dyn std::error::Error + Send + Sync>>
                    where B: Into<std::sync::Arc<[u8]>> + AsRef<[u8]> + Clone {
                    match self {
                        $( Self::$name(client) => {
                            let id = <<$struct as $crate::Server>::ConnectingClient as $crate::Client>::send(
                                client,
                                bytes,
                                send_options.[<$name:snake>]
                            )?;
                            Ok(RBTLMessageId::$name(id))
                        } ,)*
                    }
                }
            }

            impl<'a> RBTLServClientMut<'a> {
                pub fn send<B>(&mut self, bytes: B, send_options: RBTLSendOptions) -> Result<RBTLMessageId, Box<dyn std::error::Error + Send + Sync>>
                    where B: Into<std::sync::Arc<[u8]>> + AsRef<[u8]> + Clone {
                    match self {
                        $( Self::$name(client) => {
                            let id = <<$struct as $crate::Server>::ServClient as $crate::ServClient>::send(
                                client,
                                bytes,
                                send_options.[<$name:snake>]
                            )?;
                            Ok(RBTLMessageId::$name(id))
                        } ,)*
                    }
                }

                #[inline]
                /// Returns the average ping in ms over the last given seconds.
                ///
                /// Returns `None` if there are no records yet or if the functionality is not available,
                /// but returns the latest value if the amount of seconds is too small
                pub fn ping(&self, seconds: f32) -> Option<f32> {
                    self.unmut().ping(seconds)
                }

                #[inline]
                pub fn is_msg_received(&self, id: &RBTLMessageId) -> Result<bool, ()> {
                    self.unmut().is_msg_received(id)
                }

                #[inline]
                pub fn status(&self) -> $crate::Status {
                    self.unmut().status()
                }

                pub fn kind(&self) -> RBTLProtocolKind {
                    match self {
                        $( Self::$name(_) => RBTLProtocolKind::$name, )*
                    }
                }
            }

            impl<'a> RBTLServClient<'a> {
                /// Returns the average ping in ms over the last given seconds.
                ///
                /// Returns `None` if there are no records yet or if the functionality is not available,
                /// but returns the latest value if the amount of seconds is too small
                pub fn ping(&self, seconds: f32) -> Option<f32> {
                    match self {
                        $( Self::$name(client) => {
                            <<$struct as $crate::Server>::ServClient as $crate::ServClient>::ping(client, seconds)
                        } ,)*
                    }
                }

                pub fn is_msg_received(&self, msg_id: &RBTLMessageId) -> Result<bool, ()> {
                    match (self, msg_id) {
                        $( (Self::$name(client), RBTLMessageId::$name(id)) => {
                            <<$struct as $crate::Server>::ServClient as $crate::ServClient>::is_msg_received(client, id)
                        },)*
                        _ => Err(())
                    }
                }

                pub fn status(&self) -> $crate::Status {
                    match self {
                        $( Self::$name(client) => {
                            <<$struct as $crate::Server>::ServClient as $crate::ServClient>::status(client)
                        } ,)*
                    }
                }

                pub fn kind(&self) -> RBTLProtocolKind {
                    match self {
                        $( Self::$name(_) => RBTLProtocolKind::$name, )*
                    }
                }
            }

            impl RBTLProtocolKind {
                pub fn rbtl_protocol_name(&self) -> &'static str {
                    match self {
                        $( Self::$name => <$struct as $crate::rbtl_core::Server>::RBTL_PROTOCOL_NAME, )*
                    }
                }

                pub fn rbtl_protocol_id(&self) -> u8 {
                    match self {
                        $( Self::$name => <$struct as $crate::rbtl_core::Server>::RBTL_PROTOCOL_ID, )*
                    }
                }

                pub fn from_rbtl_protocol_id(id: u8) -> Option<Self> {
                    $( if <$struct as $crate::rbtl_core::Server>::RBTL_PROTOCOL_ID == id {
                        return Some(Self::$name)
                    } )*
                    None
                }
            }

            impl std::fmt::Display for RBTLProtocolKind {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
                    write!(f, "{}", self.rbtl_protocol_name())
                }
            }

            impl RBTLListener {
                /// Create a listener with custom options for each listener type
                pub fn new<'a>(stem: &'a RBTLServStem<'a>, params: RBTLServCreateParams) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
                    Self::new_with(stem, params, Default::default())
                }

                /// Create a listener with custom options and server config for each listener type
                pub fn new_with<'a>(stem: &'a RBTLServStem<'a>, params: RBTLServCreateParams, config: RBTLServConfig) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
                    Ok(Self {
                        $( [<$name:snake>] : params.[<$name:snake>].and_then(|params| {
                                stem.[<$name:snake>].as_ref().and_then(|stem| {
                                    match <$struct as $crate::rbtl_core::Server>::new_with(stem, params, config.[<$name:snake>]) {
                                        Ok(s) => Some(s),
                                        Err(e) => {
                                            $crate::log::error!(target: "rbtl_macr",
                                                "error initalizing rbtl server's {} protocol: {}",
                                                <$struct as $crate::rbtl_core::Server>::RBTL_PROTOCOL_NAME,
                                                e
                                            );
                                            None
                                        }
                                    }
                                })
                            })
                        ,)*
                    })
                }

                /// Returns the amount of adapters currently coded
                pub fn adapters_max() -> usize {
                    0
                        $( + <$struct as $crate::rbtl_core::Server>::RBTL_PROTOCOL_ID as usize * 0 + 1 )*
                }

                /// Returns the amount of adapters available (initialized)
                pub fn adapters_len(&self) -> usize {
                    0
                        $( + if self.[<$name:snake>].is_some() { 1 } else { 0 } )*
                }

                pub fn set_config(&mut self, config: RBTLServConfig) {
                    $(
                        if let Some(s) = self.[<$name:snake>].as_mut() {
                            <$struct as $crate::Server>::set_config(s, config.[<$name:snake>])
                        };
                    )*
                }

                pub fn get_config(&mut self) -> RBTLServConfig {
                    RBTLServConfig {
                        $( [<$name:snake>]: self.[<$name:snake>].as_ref().map(|s|
                                <$struct as $crate::Server>::get_config(s)
                            ).unwrap_or_default(),
                        )*
                    }
                }

                /// Send a message to all remotes
                ///
                /// Note that even if you receive an error, the other remotes may still have their messages sent
                pub fn send_all<B>(&mut self, bytes: B, send_options: RBTLSendOptions) -> Result<(), Vec<$crate::Error>>
                    where B: Into<std::sync::Arc<[u8]>> + AsRef<[u8]> + Clone 
                {
                    let mut v = vec![];
                    $(
                        if let Some(s) = self.[<$name:snake>].as_mut() {
                            let r = <$struct as $crate::Server>::send_all(
                                s,
                                bytes.clone(),
                                send_options.[<$name:snake>]
                            );
                            if let Err(e) = r {
                                let msg = format!("protocol {} send_all error",
                                    <$struct as $crate::Server>::RBTL_PROTOCOL_NAME
                                );
                                v.push($crate::Error::from_cause(msg, e));
                            }
                        };
                    )*
                    if v.len() > 0 {
                        Err(v)
                    } else {
                        Ok(())
                    }
                }

                pub fn get<'a>(&'a self, key: &RBTLKey) -> Option<RBTLServClient<'a>> {
                    match key {
                        $(
                            RBTLKey::$name(k) => self.[<$name:snake>].as_ref()
                                .and_then(|s| <$struct as $crate::Server>::get(s, k))
                                .map(|serv_client| RBTLServClient::$name(serv_client)),
                        )*
                    }
                }

                pub fn get_mut<'a>(&'a mut self, key: &RBTLKey) -> Option<RBTLServClientMut<'a>> {
                    match key {
                        $(
                            RBTLKey::$name(k) => self.[<$name:snake>].as_mut()
                                .and_then(|s| <$struct as $crate::Server>::get_mut(s, k))
                                .map(|serv_client| RBTLServClientMut::$name(serv_client)),
                        )*
                    }
                }

                /// Returns the amount of remotes registered
                pub fn len(&self) -> usize {
                    $( self.[<$name:snake>].as_ref().map_or(0, |s| <$struct as $crate::Server>::len(s)) + )*
                    0
                }

                /// Returns the amount of remotes currently connected
                pub fn connected_len(&self) -> usize {
                    $( self.[<$name:snake>].as_ref().map_or(0, |s| <$struct as $crate::Server>::connected_len(s)) + )*
                    0
                }

                /// Iters mutably through all remotes
                pub fn iter_mut<'a>(&'a mut self) -> impl Iterator<Item=(RBTLKey, RBTLServClientMut<'a>)> {
                    std::iter::empty::<(RBTLKey, RBTLServClientMut)>()
                        $(
                            .chain(
                                self.[<$name:snake>].iter_mut().map(|s|
                                    <$struct as $crate::Server>::iter_mut(s)
                                ).flatten()
                                .map(|(key, sclient)| (RBTLKey::$name(key.clone()), RBTLServClientMut::$name(sclient)) )
                            )
                        )*
                }

                /// Iters through all remotes
                pub fn iter<'a>(&'a self) -> impl Iterator<Item=(RBTLKey, RBTLServClient<'a>)> {
                    std::iter::empty::<(RBTLKey, RBTLServClient)>()
                        $(
                            .chain(
                                self.[<$name:snake>].iter().map(|s|
                                    <$struct as $crate::Server>::iter(s)
                                ).flatten()
                                .map(|(key, sclient)| (RBTLKey::$name(key.clone()), RBTLServClient::$name(sclient)) )
                            )
                        )*
                }

                /// Drains all events of all remotes. Must call `process` beforehand
                pub fn drain_events<'a>(&'a mut self) -> impl Iterator<Item=(RBTLKey, $crate::rbtl_core::Event)> + 'a {
                    std::iter::empty::<(RBTLKey, $crate::rbtl_core::Event)>()
                        $(
                            .chain(
                                self.[<$name:snake>].iter_mut().map(|s|
                                    <$struct as $crate::Server>::drain_events(s)
                                ).flatten()
                                .map(|(key, event)| (RBTLKey::$name(key), event) )
                            )
                        )*
                }

                /// Gets the next event from any remote. Must be called in a loop until it returns None for best result.
                pub fn next_event(&mut self) -> Option<(RBTLKey, $crate::rbtl_core::Event)> {
                    std::iter::empty::<(RBTLKey, $crate::rbtl_core::Event)>()
                        $(
                            .chain(
                                self.[<$name:snake>].iter_mut().flat_map(|s|
                                    <$struct as $crate::Server>::next_event(s)
                                )
                                .map(|(key, event)| (RBTLKey::$name(key), event) )
                            )
                        )*
                        .next()
                }

                /// Return the connection info for this server.
                /// 
                /// In theory, if this is sent to some clients, they should be able to connect to this remote.
                ///
                /// If this returns None, this means that the listeners are not ready yet and you should try
                /// again the next frame or so.
                pub fn connect_info(&self) -> Option<RBTLConnectInfo> {
                    Some(RBTLConnectInfo {
                        $( [<$name:snake>] : if let Some(s) = self.[<$name:snake>].as_ref() {
                            <$struct as $crate::rbtl_core::Server>::connect_info(s)?
                        } else {
                            type _S = <$struct as $crate::rbtl_core::Server>::StateError;
                            Err(<_S as $crate::rbtl_core::ServerStateError>::new_unavailable())
                        },)*
                    })
                }

                pub fn end(&mut self) {
                    $(
                        if let Some(s) = self.[<$name:snake>].as_mut() {
                            <$struct as $crate::Server>::end(s);
                        }
                    )*
                }

                pub fn disconnect(&mut self, key: &RBTLKey) -> bool {
                    match key {
                        $(
                            RBTLKey::$name(k) => self.[<$name:snake>].as_mut()
                                .map(|s| <$struct as $crate::Server>::disconnect(s, k))
                                .unwrap_or(false),
                        )*
                    }
                }

                /// Processes event to be drained at a later time. Must be called regularly
                pub fn process(&mut self) {
                    $(
                        if let Some(s) = self.[<$name:snake>].as_mut() {
                            <$struct as $crate::Server>::process(s);
                        }
                    )*
                }

                /// Does some post-processing after reading or sending messages, every loop
                pub fn post_process(&mut self) {
                    $(
                        if let Some(s) = self.[<$name:snake>].as_mut() {
                            <$struct as $crate::Server>::post_process(s);
                        }
                    )*
                }
            }
        }

        /// The Async version or RBTLClient.
        /// 
        /// There is no "process" to call, it's all called from another thread.
        pub struct RBTLAsyncClient {
            inner: RBTLAsyncClientInner,
            handle: Option<std::thread::JoinHandle<()>>,
            // client uses 2 Vec of events to swap and avoid reallocation, one is in a lock,
            // and the other outside of it. every time the events need to be drained, the 2 vecs are swapped
            // so that we can have a safe lifetime (outside of lock) for an iterator to the draining events
            pending_events: Vec<$crate::rbtl_core::Event>,
        }

        struct RBTLAsyncClientInner {
            pub (self) client: std::sync::Arc<std::sync::Mutex<RBTLClient>>,
            pub (self) should_stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
            pub (self) events: std::sync::Arc<std::sync::Mutex<Vec<$crate::rbtl_core::Event>>>
        }

        impl Drop for RBTLAsyncClient {
            /// Does not block: the thread is told to stop, and finishes the graceful end on its own.
            ///
            /// If the program exits right after, the end may not reach the remote. Use `stop_and_wait` to make sure.
            fn drop(&mut self) {
                self.send_stop();
                // dropping a JoinHandle detaches the thread: it keeps running until its loop ends
                drop(self.handle.take());
            }
        }

        impl RBTLAsyncClient {

            /// How long the client keeps running after `send_stop` (or drop) by default, see `new_with_graceful_end`
            pub const DEFAULT_GRACEFUL_END: std::time::Duration = std::time::Duration::from_millis(250);

            fn spawn_thread_loop(inner: &RBTLAsyncClientInner, graceful_end: std::time::Duration) -> std::thread::JoinHandle<()> {
                const WAIT_DUR: std::time::Duration = std::time::Duration::from_millis(1);

                let should_stop = std::sync::Arc::clone(&inner.should_stop);
                let client = std::sync::Arc::clone(&inner.client);
                let events = std::sync::Arc::clone(&inner.events);

                std::thread::spawn(move || {
                    // set when we are asked to stop: until then, we keep processing so that the remote
                    // receives our end, and our last messages can still be resent if they were lost
                    let mut end_deadline: Option<std::time::Instant> = None;

                    loop {
                        std::thread::sleep(WAIT_DUR);
                        let mut guard = client.lock().expect("poison");
                        if should_stop.load(std::sync::atomic::Ordering::Relaxed) {
                            // "should stop" branch
                            let now = std::time::Instant::now();
                            let deadline = match end_deadline {
                                Some(deadline) => deadline,
                                // already disconnected: nothing left to send
                                None if guard.status().is_conn_over() => now,
                                None => {
                                    guard.end();
                                    now + graceful_end
                                },
                            };
                            end_deadline = Some(deadline);
                            if now >= deadline {
                                break;
                            }
                            guard.process();
                            continue;
                        }

                        // "running" branch
                        guard.process();
                        let mut events_guard = events.lock().expect("events poison");
                        events_guard.extend(guard.drain_events());
                        drop(events_guard);
                        guard.post_process();
                        drop(guard);
                    }
                })
            }

            pub fn new(client: RBTLClient) -> Self {
                Self::new_with_graceful_end(client, Self::DEFAULT_GRACEFUL_END)
            }

            /// Same as `new`, but when stopped (or dropped), the client keeps running for `graceful_end` after
            /// ending the connection, so the remote has time to receive the end and our last messages.
            ///
            /// `stop_and_wait` blocks for up to that long, dropping the client does not block.
            pub fn new_with_graceful_end(client: RBTLClient, graceful_end: std::time::Duration) -> Self {
                use std::sync::Arc;
                let client = Arc::new(std::sync::Mutex::new(client));
                let should_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

                let inner = RBTLAsyncClientInner { client, should_stop, events: Default::default() };
                let handle = Self::spawn_thread_loop(&inner, graceful_end);
                Self { inner, handle: Some(handle), pending_events: Default::default() }
            }

            /// Accesses the underlying RBTLClient through a closure
            ///
            /// When the closure starts, the lock is taken, and when it ends the lock is given back.
            ///
            /// Avoid long running operations in this closure, as otherwise the remote will probably
            /// not receive data correctly or in time.
            pub fn with_lock<O, F: FnOnce(&mut RBTLClient) -> O>(&self, f: F) -> O {
                let mut guard = self.inner.client.lock().expect("poison");
                f(&mut *guard)
            }
            
            pub fn status(&self) -> $crate::rbtl_core::Status {
                self.with_lock(|c| c.status())
            }

            pub fn set_config(&mut self, config: RBTLClientConfig) {
                self.with_lock(move |c| c.set_config(config))
            }

            pub fn get_config(&self) -> RBTLClientConfigSingle {
                self.with_lock(move |c| c.get_config())
            }

            pub fn kind(&self) -> RBTLProtocolKind {
                self.with_lock(move |c| c.kind())
            }

            /// Drain events
            ///
            /// Note: only use `drain_events` OR `next_event`, using both at the same time may cause issues,
            /// such as needing to drain twice to get all the messages at once.
            pub fn drain_events<'a>(&'a mut self) -> impl Iterator<Item=$crate::rbtl_core::Event> + 'a {
                if !self.pending_events.is_empty() {
                    return self.pending_events.drain(..)
                }
                let mut events_guard = self.inner.events.lock().expect("poison");
                std::mem::swap(&mut self.pending_events, &mut events_guard);
                drop(events_guard);
                self.pending_events.drain(..)
            }

            /// Get the next event
            /// 
            /// Internally, the lock is only used once to drain all events from the thread, and until the messages
            /// are processed.
            pub fn next_event(&mut self) -> Option<$crate::rbtl_core::Event> {
                if self.pending_events.is_empty() {
                    let mut events_guard = self.inner.events.lock().expect("poison");
                    std::mem::swap(&mut self.pending_events, &mut events_guard);
                    drop(events_guard);
                    self.pending_events.reverse();
                }
                self.pending_events.pop()
            }

            pub fn end(&mut self) {
                self.with_lock(move |c| c.end())
            }

            pub fn is_msg_received(&self, msg_id: &RBTLMessageId) -> Result<bool, ()> {
                self.with_lock(|c| c.is_msg_received(msg_id))
            }

            pub fn send<B>(&mut self, bytes: B, send_options: RBTLSendOptions) -> Result<RBTLMessageId, Box<dyn std::error::Error + Send + Sync>>
                where B: Into<std::sync::Arc<[u8]>> + AsRef<[u8]> + Clone + 'static {
                self.with_lock(|c| c.send(bytes, send_options))
            }

            pub fn send_stop(&self) {
                self.inner.should_stop.store(true, std::sync::atomic::Ordering::Relaxed);
            }

            /// Stops the thread until the async client is completed.
            pub fn wait(&mut self) {
                let Some(handle) = self.handle.take() else {
                    return;
                };
                if let Err(_e) = handle.join() {
                    $crate::log::error!(target: "rbtl_macr", "fatal error while waiting for rbtl async_client stop");
                }
            }

            /// Stops the AsyncClient, and waits until everything is cleaned up (up to the graceful end duration).
            ///
            /// Unlike drop, this blocks: use it when the program is about to exit, so that the end reaches the remote.
            pub fn stop_and_wait(mut self) {
                self.send_stop();
                self.wait();
            }
        }
    }
}

#[macro_export]
#[cfg(feature = "serde")]
/// Creates and exports RBTL structs (serde version)
macro_rules! rbtl_structs {
    ( $([$name:ident, $struct:ty] $(,)* )* ) => {
        $crate::_rbtl_structs_impl! {
            $([$name, $struct],)*
        }

        $crate::paste::paste! {
            // in an anonymous const so these imports do not leak into the module calling the macro
            const _: () = {
            use $crate::serde::{Serialize, Deserialize, Serializer, Deserializer};
            use $crate::serde::de::{MapAccess, Visitor};
            use $crate::serde::ser::SerializeMap;
            use std::fmt;

            impl Serialize for RBTLConnectInfo {
                fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error> where S: Serializer {

                    let mut n = 0;
                    $( if self.[<$name:snake>].is_ok() { n += 1 }; )*

                    let mut map = serializer.serialize_map(Some(n))?;

                    $(
                        let bytes: Option<Vec<u8>> = self.[<$name:snake>]
                            .as_ref()
                            .ok()
                            .and_then(|r| r.clone().try_into().ok());
                        if let Some(bytes) = bytes {
                            map.serialize_entry(&<$struct as $crate::Server>::RBTL_PROTOCOL_ID, &bytes.into_boxed_slice())?
                        }
                    )*
                    map.end()
                }
            }

            impl<'de> Deserialize<'de> for RBTLClientConnectInfo {
                fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
                where
                    D: Deserializer<'de>,
                {
                    struct ConnectInfoParsedVisitor;
                    
                    impl<'de> Visitor<'de> for ConnectInfoParsedVisitor {
                        type Value = RBTLClientConnectInfo;
                        
                        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                            formatter.write_str("ConnectInfo")
                        }
                        
                        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                        where
                            A: MapAccess<'de>,
                        {
                            let mut unknown = Vec::new();
                            $( let mut [<$name:snake>]: Option<<$struct as $crate::Server>::ConnectInfo> = None; )*
                            
                            while let Some((key, value)) = map.next_entry::<u8, Box<[u8]>>()? {
                                let mut found = false;
                                $(
                                    if key == <$struct as $crate::Server>::RBTL_PROTOCOL_ID {
                                        [<$name:snake>] = <$struct as $crate::Server>::ConnectInfo::try_from(&*value).ok();
                                        found = true;
                                    }
                                )*
                                if !found {
                                    unknown.push((key, value));
                                }
                            }
                            
                            Ok(RBTLClientConnectInfo {
                                $([<$name:snake>],)*
                                unknown
                            })
                        }
                    }
                    
                    deserializer.deserialize_map(ConnectInfoParsedVisitor)
                }
            }
            };
        }
    }
}


#[cfg(not(feature = "serde"))]
#[macro_export]
/// Creates and exports RBTL structs (non-serde version)
///
/// # Example
/// 
/// ```rust
/// // defines RBTLAsyncClient, RBTLClientConnectInfo, RBTLConnectInfo, RBTLConnector, RBTLListener, RBTLMessageId, etc
/// rbtl::rbtl_structs! {
///     [Rudp, rbtl_rudp::Listener]
///     [Tcp, rbtl_tcp::Listener]
/// }
/// ```
macro_rules! rbtl_structs {
    ( $([$name:ident, $struct:ty] $(,)* )* ) => {
        $crate::_rbtl_structs_impl! {
            $([$name, $struct],)*
        }
    }
}

#[cfg(feature = "default-export")]
pub (crate) use rbtl_structs;