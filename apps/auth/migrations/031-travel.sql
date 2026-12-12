-- One approximate position per user within this realm. No IP address or city.
CREATE TABLE "allauthTravel" (
  "userId" text PRIMARY KEY REFERENCES "user"(id) ON DELETE CASCADE,
  latitude smallint NOT NULL CHECK (latitude BETWEEN -90 AND 90),
  longitude smallint NOT NULL CHECK (longitude BETWEEN -180 AND 180),
  radius smallint NOT NULL CHECK (radius BETWEEN 0 AND 200),
  version integer NOT NULL CHECK (version > 0),
  "observedAt" timestamptz NOT NULL DEFAULT statement_timestamp()
);
CREATE INDEX "allauthTravel_expiry" ON "allauthTravel" ("observedAt");
