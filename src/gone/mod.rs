//! 0.6 rev1 placeholder shim. `crate::gone::{edge,persist,verify}` glob
//! re-export the real substrate crates; every item DEFINED here is a name the
//! substrate no longer exports (edge 47 rev 1, persist v62, verify v23.8.0),
//! kept as an empty placeholder so day-one signatures still type. Bodies that
//! used one are `todo!` stubs. Each placeholder is a port item; see
//! FSD/SERVER_0_6_REV1_PARKED.md. `lens` is the deleted in-tree lens-core.

pub mod retired;
#[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
pub mod edge {
    pub use ciris_edge::*;
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct Introductions;
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct OpaqueResponse;
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct OpaqueRequestContext;
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct OpaqueAnswer;
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct Edge;
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ContentResult;
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct VerifiedEnvelopeSnapshot;
    pub trait RootingDirectory {}
    pub fn current_edge() { todo!("0.6 rev1: current_edge is gone") }
    pub const WIRE_VOCABULARY_HASH: () = ();
    pub use self::identity::LocalSigner;
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod blob_swarm {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct PersistBlobChunkSource;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ChunkSourceRefusal;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ContentScope;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct BlobMeaning;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct RevocationRegister;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct PullSink;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct BlobPuller;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct PullConfig;
        pub trait BlobChunkSource {}
        pub trait BlobEvictor {}
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod store_gate {
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ConsentDisposition;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct OperatorStoreConsent;
        }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod chat {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct PairRole;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct UnopenedReason;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ChatMessage;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct Body;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ComposerReason;
        pub fn new_room_community_key_id() { todo!("0.6 rev1: chat::new_room_community_key_id is gone") }
        pub fn community() { todo!("0.6 rev1: chat::community is gone") }
        pub fn signed_community() { todo!("0.6 rev1: chat::signed_community is gone") }
        pub fn welcome_for() { todo!("0.6 rev1: chat::welcome_for is gone") }
        pub fn rows_in_room() { todo!("0.6 rev1: chat::rows_in_room is gone") }
        pub fn apply_room_commits() { todo!("0.6 rev1: chat::apply_room_commits is gone") }
        pub fn commit_attestation_in() { todo!("0.6 rev1: chat::commit_attestation_in is gone") }
        pub fn pair_proposal_for() { todo!("0.6 rev1: chat::pair_proposal_for is gone") }
        pub fn accept_pair_proposal() { todo!("0.6 rev1: chat::accept_pair_proposal is gone") }
        pub fn open_pair_room() { todo!("0.6 rev1: chat::open_pair_room is gone") }
        pub fn chat_message_attestation_in() { todo!("0.6 rev1: chat::chat_message_attestation_in is gone") }
        pub fn chat_message_attachment_in() { todo!("0.6 rev1: chat::chat_message_attachment_in is gone") }
        pub fn composer_is_authors() { todo!("0.6 rev1: chat::composer_is_authors is gone") }
        pub fn chat_message_supersede_in() { todo!("0.6 rev1: chat::chat_message_supersede_in is gone") }
        pub fn chat_message_withdraw_in() { todo!("0.6 rev1: chat::chat_message_withdraw_in is gone") }
        pub fn chat_message_recant_in() { todo!("0.6 rev1: chat::chat_message_recant_in is gone") }
        pub fn pair_community_key_id() { todo!("0.6 rev1: chat::pair_community_key_id is gone") }
        pub fn commits_from() { todo!("0.6 rev1: chat::commits_from is gone") }
        pub fn key_package_attestation_in() { todo!("0.6 rev1: chat::key_package_attestation_in is gone") }
        pub fn key_package_from() { todo!("0.6 rev1: chat::key_package_from is gone") }
        pub fn welcome_attestation_in() { todo!("0.6 rev1: chat::welcome_attestation_in is gone") }
        pub const CHAT_ATTESTATION_PREFIX: () = ();
        pub const PAIR_COMMUNITY_PREFIX: () = ();
        pub const WELCOME_DIMENSION: () = ();
        pub const CHAT_MESSAGE_DIMENSION: () = ();
        pub const FIELD_COMMUNITY_ID: () = ();
        pub const FIELD_CONTENT_TYPE: () = ();
        pub const FIELD_ON_BEHALF_OF: () = ();
        pub const FIELD_REASON_CODE: () = ();
        pub const KEY_PACKAGE_DIMENSION: () = ();
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod pair_community_key_id {
        }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod cohort_addressing {
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod scope_for {
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod snapshot_for_nodes {
        }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod cohort_scope {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CohortScope;
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod community_roster {
        pub fn community_membership_widening() { todo!("0.6 rev1: community_roster::community_membership_widening is gone") }
        pub fn community_membership_revocation() { todo!("0.6 rev1: community_roster::community_membership_revocation is gone") }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod contact {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct PersistLens;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ContactResolution;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct LadderStall;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct DirectoryLens;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct Subject;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct IdentityKind;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ReticulumRoutes;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct Rung;
        pub fn resolve_contact() { todo!("0.6 rev1: contact::resolve_contact is gone") }
        pub fn resolve() { todo!("0.6 rev1: contact::resolve is gone") }
        pub fn discover() { todo!("0.6 rev1: contact::discover is gone") }
        pub fn log_rung() { todo!("0.6 rev1: contact::log_rung is gone") }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod content_occurrence {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct Provisioned;
        pub fn ensure_content_occurrence() { todo!("0.6 rev1: content_occurrence::ensure_content_occurrence is gone") }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod provision_engine_occurrence {
        }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod events {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct EventBus;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct EventSeverity;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct EventKind;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct NetworkEvent;
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod files {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct FileStreamWrite;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct Descriptor;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct FileError;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct FileRow;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct PublishedFile;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct FileLifecycle;
        pub fn belongs_to() { todo!("0.6 rev1: files::belongs_to is gone") }
        pub const STREAM_WINDOW_BYTES: u64 = 1 << 20;
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod first_contact {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct DirectoryOwnerBinding;
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod group_content {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct PersistGroupContentStore;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct OpenRequest;
        pub trait GroupContentStore {}
        pub fn aad_for_open() { todo!("0.6 rev1: group_content::aad_for_open is gone") }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod identity {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct LocalSigner;
        pub fn sign_bound_hybrid() { todo!("0.6 rev1: identity::sign_bound_hybrid is gone") }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod membership {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct GroupScope;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct MembershipWidener;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct MembershipError;
        pub fn propose() { todo!("0.6 rev1: membership::propose is gone") }
        pub fn dimension_of() { todo!("0.6 rev1: membership::dimension_of is gone") }
        pub fn widen_on_acceptance() { todo!("0.6 rev1: membership::widen_on_acceptance is gone") }
        pub const ACCEPTANCE_DIMENSION: () = ();
        pub const RULE_SUPERSEDE_CANNOT_ADD: () = ();
        pub const DECLINE_DIMENSION: () = ();
        pub const PROPOSAL_DIMENSION: () = ();
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod messages {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct MessageType;
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod mls {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CohortGroups;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct InstalledRoom;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CohortGroup;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CohortCommit;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ScopeStateProvider;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CommitClaim;
        pub fn readdress_persisted_rooms() { todo!("0.6 rev1: mls::readdress_persisted_rooms is gone") }
        pub fn key_material_to_bytes() { todo!("0.6 rev1: mls::key_material_to_bytes is gone") }
        pub fn key_material_from_bytes() { todo!("0.6 rev1: mls::key_material_from_bytes is gone") }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod cohort_group {
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CohortKeyMaterial;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CohortCommit;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CohortGroup;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CommitClaim;
            #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
            pub mod key_package_from_bytes {
            }
            #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
            pub mod key_package_to_bytes {
            }
            #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
            pub mod mint_cohort_key_material {
            }
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod scope_state {
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct MlsStateUnavailable;
            #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
            pub mod open_mls_state {
            }
        }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod receipts {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct StreamSthClaim;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct Received;
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod replication {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct RevocationWiring;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ReplicationRuntime;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct EnvelopeKind;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ReplicationPeer;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ReplicationRuntimeConfig;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CohortProvider;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct SealedContentWiring;
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod attestation_bind {
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CrossingBasis;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct Shared;
            #[derive(Debug, Clone, Copy, Default)] pub struct Signers<'a>(pub std::marker::PhantomData<(&'a (),)>);
            pub fn withdraws_attestation() { todo!("0.6 rev1: replication::attestation_bind::withdraws_attestation is gone") }
            pub const DEFAULT_CONSENT_PREFIXES: () = ();
            #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
            pub mod share {
            }
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod bridge {
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod coordinator {
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct PullDispatched;
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod protocol {
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct EnvelopeKind;
        }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod sas {
        pub fn peer_sas_words() { todo!("0.6 rev1: sas::peer_sas_words is gone") }
        pub fn peer_sas_digits() { todo!("0.6 rev1: sas::peer_sas_digits is gone") }
        pub const DEFAULT_SAS_WORDS: () = ();
        pub const DEFAULT_SAS_DIGITS: () = ();
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod scope_lifecycle {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ScopeLifecycle;
        pub const DEFAULT_CONVERGENCE_WINDOW: () = ();
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod scope_room {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ScopeRoom;
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod self_room {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct HeldRoom;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct SelfRoomAction;
        pub fn room() { todo!("0.6 rev1: self_room::room is gone") }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod transport {
        pub use ciris_edge::transport::*;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct PendingDelivery;
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod direct_path {
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct DirectLinksConfig;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct DirectAccept;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct Proposing;
            pub fn second_observer_of() { todo!("0.6 rev1: transport::direct_path::second_observer_of is gone") }
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod link_shaping {
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct DeviceState;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ShapingPolicy;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct DeviceKind;
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod reticulum {
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ReticulumAuth;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ReticulumTransport;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ReticulumTransportConfig;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ReticulumInterfaceConfig;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct TcpClientInterfaceConfig;
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod store_and_forward {
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct MemoryStoreAndForward;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct StoreAndForward;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct StoreAndForwardConfig;
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod transit_kex_custody {
            #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
            pub mod seed_path {
            }
        }
    }
}
#[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
pub mod persist {
    pub use ciris_persist::*;
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod federation {
        pub use ciris_persist::federation::*;
        // 0.6 rev 9: deleted by persist 62.0.0 (2da3d938); see retired.rs.
        pub use super::super::retired::{precedence, trust_root, KeyStatementFold, KeyStatementStanding};
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod self_roster {
            pub use ciris_persist::federation::self_roster::*;
            pub use super::super::super::retired::vote_envelope;
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod admission {
            pub use ciris_persist::federation::admission::*;
            pub fn admission_identity_for_writer() { todo!("0.6 rev1: federation::admission::admission_identity_for_writer is gone") }
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod genesis {
            pub use ciris_persist::federation::genesis::*;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct GenesisAuthorization;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct GenesisBundle;
            pub fn effective_accord_holder_records() { todo!("0.6 rev1: federation::genesis::effective_accord_holder_records is gone") }
            pub fn canonical_genesis_bundle() { todo!("0.6 rev1: federation::genesis::canonical_genesis_bundle is gone") }
            pub fn parse_genesis_bundle() { todo!("0.6 rev1: federation::genesis::parse_genesis_bundle is gone") }
            pub fn accord_family_genesis_record() { todo!("0.6 rev1: federation::genesis::accord_family_genesis_record is gone") }
            #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
            pub mod accord_holder_genesis_records {
            }
            #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
            pub mod amend {
                #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct AmendRefused;
                #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct AmendState;
            }
            #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
            pub mod bundle {
                #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
                pub mod authorization_digest {
                }
            }
            #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
            pub mod ceremony {
                #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct Partial;
                #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CeremonyError;
                #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CeremonyInputs;
                #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CeremonyState;
                #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct CommunityInput;
                #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ServeNodeInput;
            }
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod register {
            pub use ciris_persist::federation::register::*;
            pub use super::super::super::retired::fold_key_statement_standing;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct AdoptScrubOutcome;
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod rooting {
            pub use ciris_persist::federation::rooting::*;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct RootingVerdict;
            #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
            pub mod root_binding {
            }
        }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod prelude {
        pub use ciris_persist::prelude::*;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct HybridPolicy;
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod verify_hybrid {
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod verify_hybrid_via_directory {
        }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod signing {
        pub use ciris_persist::signing::*;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct LocalSelfSigner;
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod verify {
        pub use ciris_persist::verify::*;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct HybridPolicy;
        pub fn verify_hybrid() { todo!("0.6 rev1: verify::verify_hybrid is gone") }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod hybrid {
            pub use ciris_persist::verify::hybrid::*;
            pub fn verify_hybrid() { todo!("0.6 rev1: verify::hybrid::verify_hybrid is gone") }
        }
    }
}
#[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
pub mod lens {
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct RowFidelity;
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ServeFidelityProvider;
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct LensCore;
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct PeerAcl;
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct ScoringConfig;
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct UxConfig;
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod capture {
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod client {
            pub fn set_on_sealed() { todo!("0.6 rev1: capture::client::set_on_sealed is gone") }
        }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod key_id {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct FederationKeyId;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct KeyIdNamespace;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct KeyIdNamespaceError;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct NotEd25519;
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod classify {
        }
    }
}
#[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
pub mod verify {
    pub use ciris_verify_core::*;
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod accord_custody_attestation {
        pub use ciris_verify_core::accord_custody_attestation::*;
        pub fn verify_accord_custody_attestation() { todo!("0.6 rev1: accord_custody_attestation::verify_accord_custody_attestation is gone") }
        pub const CUSTODY_TIER_PORTABLE_2FA: () = ();
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod custody_attestation_to_platform_attestation {
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod produce_accord_custody_attestation {
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod verify_accord_custody_attestation {
        }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod accord_genesis {
        pub use ciris_verify_core::accord_genesis::*;
        pub fn accord_roster_from_family() { todo!("0.6 rev1: accord_genesis::accord_roster_from_family is gone") }
        pub const IDENTITY_TYPE_ACCORD_HOLDER: () = ();
        pub const ACCORD_CONSENSUS_PROTOCOL: () = ();
        pub const ACCORD_FAMILY_GENESIS_KIND: () = ();
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod accord_invocation_status {
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod accord_quorum_from_family {
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod assemble_accord_family_genesis {
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod build_accord_family_envelope {
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod build_accord_invocation_object {
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod co_sign_accord_family {
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod founder_member {
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod parse_accord_invocation {
        }
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod produce_accord_holder_record {
        }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod humanity_accord {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct Invocation;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct InvocationKind;
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct InvocationDedup;
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod substrate {
        pub use ciris_verify_core::substrate::*;
        #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
        pub mod preimage {
            pub use ciris_verify_core::substrate::preimage::*;
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)] pub struct BoundHybridSig;
            #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
            pub mod verify_bound_hybrid {
            }
        }
    }
    #[allow(dead_code, unused_imports, non_camel_case_types, non_upper_case_globals, clippy::all)]
    pub mod transport_binding {
        pub use ciris_verify_core::transport_binding::*;
        pub fn produce_signed_identity_occurrence() { todo!("0.6 rev1: transport_binding::produce_signed_identity_occurrence is gone") }
    }
}
