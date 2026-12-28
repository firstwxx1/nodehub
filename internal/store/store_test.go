package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestMigrateV3ToV4ServerlessColumn(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_version (v INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := raw.Exec(migrations[i]); err != nil {
			t.Fatalf("seed migration %d: %v", i+1, err)
		}
		if _, err := raw.Exec(`INSERT INTO schema_version(v) VALUES (?)`, i+1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.Exec(`INSERT INTO servers(name,host,region,token_hash,enabled,created_at) VALUES('old-vps','1.2.3.4','JP','tokhash',1,1000)`); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open legacy v3 db: %v", err)
	}
	defer st.DB.Close()

	list, err := st.ListServers()
	if err != nil || len(list) != 1 {
		t.Fatalf("list after v4 migration: %v %+v", err, list)
	}
	if list[0].Name != "old-vps" || list[0].Serverless {
		t.Fatalf("legacy server should default serverless=false, got %+v", list[0])
	}
	list[0].Serverless = true
	if err := st.UpdateServer(list[0]); err != nil {
		t.Fatalf("update serverless after migration: %v", err)
	}
	got, err := st.GetServer(list[0].ID)
	if err != nil || !got.Serverless {
		t.Fatalf("expected serverless=true after update, got %+v err=%v", got, err)
	}
}
