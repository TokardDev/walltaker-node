CREATE TABLE node_bridge_peers (
  peer_id varchar(32) PRIMARY KEY,
  stream varchar(22) NOT NULL,
  -- NULL until a full snapshot is in.
  cursor bigint CHECK (cursor >= 0),
  snapshot_head bigint,
  kinds varchar(5)[] NOT NULL DEFAULT '{}',
  -- kind:bucket
  repair varchar(8)[] NOT NULL DEFAULT '{}',
  updated_at timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE node_bridge_actors (
  peer_id varchar(32) NOT NULL,
  foreign_id varchar(64) NOT NULL,
  name varchar(64),
  state text NOT NULL CHECK (state IN ('live','withdrawn','deleted')),
  card_rev varchar(64),
  -- Sent as live but not valid, still counts in digests.
  invalid boolean NOT NULL DEFAULT false,
  seq bigint,
  updated_at timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (peer_id, foreign_id),
  CHECK ((state = 'live') = (name IS NOT NULL))
);
