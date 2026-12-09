package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

const maxInteractionsPerTask = 500

// OOBSession is one task's persisted interactsh registration. SessionYAML is the
// official client's SaveSessionTo output and contains a private key/secret, so it
// is only read by the OOB manager and never returned to the UI.
type OOBSession struct {
	TaskID      int64
	ServerURL   string
	SessionYAML string
}

// OOBInteraction is one callback stored for a task. Raw holds a JSON object with
// the protocol-specific request/response transcript.
type OOBInteraction struct {
	ID            int64             `json:"id"`
	TaskID        int64             `json:"task_id"`
	Token         string            `json:"token"`
	FullID        string            `json:"full_id"`
	Protocol      string            `json:"protocol"`
	RemoteAddress string            `json:"remote_address"`
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	Query         string            `json:"query"`
	Headers       map[string]string `json:"headers"`
	Body          string            `json:"body"`
	Raw           string            `json:"raw"`
	OccurredAt    time.Time         `json:"occurred_at"`
	CreatedAt     time.Time         `json:"created_at"`
	DedupeKey     string            `json:"-"`
}

// OOBInteractionRecord adds the token metadata needed by the OAST history view.
// Body and Raw are truncated by ListOOBInteractions to keep the list response small.
type OOBInteractionRecord struct {
	OOBInteraction
	URL  string `json:"url"`
	Note string `json:"note"`
}

// LoadOOBSession returns nil (not an error) when the task has no saved session.
func (d *DB) LoadOOBSession(taskID int64) (*OOBSession, error) {
	var s OOBSession
	err := d.QueryRow(`
SELECT task_id, server_url, session_yaml
FROM oob_sessions WHERE task_id=$1`, taskID).
		Scan(&s.TaskID, &s.ServerURL, &s.SessionYAML)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func (d *DB) SaveOOBSession(taskID int64, serverURL, sessionYAML string) error {
	_, err := d.Exec(`
INSERT INTO oob_sessions(task_id, server_url, session_yaml)
VALUES ($1, $2, $3)
ON CONFLICT (task_id) DO UPDATE
SET server_url = EXCLUDED.server_url,
    session_yaml = EXCLUDED.session_yaml,
    updated_at = now()`, taskID, utf8Clean(serverURL), utf8Clean(sessionYAML))
	return err
}

func (d *DB) DeleteOOBSession(taskID int64) error {
	_, err := d.Exec(`DELETE FROM oob_sessions WHERE task_id=$1`, taskID)
	return err
}

// AddOOBToken records a callback token for a task. The same token is normally
// returned only once, but upserting keeps a repeated URL() safe.
func (d *DB) AddOOBToken(taskID int64, token, url, note string) error {
	_, err := d.Exec(`
INSERT INTO oob_tokens(task_id, token, url, note)
VALUES ($1, $2, $3, $4)
ON CONFLICT (task_id, token) DO UPDATE
SET url = EXCLUDED.url,
    note = CASE WHEN EXCLUDED.note <> '' THEN EXCLUDED.note ELSE oob_tokens.note END`,
		taskID, utf8Clean(token), utf8Clean(url), utf8Clean(note))
	return err
}

func (d *DB) OOBTokenCount(taskID int64) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM oob_tokens WHERE task_id=$1`, taskID).Scan(&n)
	return n, err
}

func (d *DB) ListOOBTokens(taskID int64) ([]string, error) {
	rows, err := d.Query(`SELECT token FROM oob_tokens WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var token string
		if err := rows.Scan(&token); err != nil {
			return nil, err
		}
		out = append(out, token)
	}
	return out, rows.Err()
}

// InsertOOBInteraction stores one callback, ignoring duplicate deliveries. It
// also prunes the task's history beyond maxInteractionsPerTask so a noisy target
// cannot grow the table without bound.
func (d *DB) InsertOOBInteraction(taskID int64, it *OOBInteraction) error {
	if it == nil {
		return errors.New("OOB interaction is nil")
	}
	headers, err := json.Marshal(cleanOOBHeaders(it.Headers))
	if err != nil {
		headers = []byte("{}")
	}
	headers = jsonbClean(headers)
	var occurred any
	if !it.OccurredAt.IsZero() {
		occurred = it.OccurredAt
	}
	res, err := d.Exec(`
INSERT INTO oob_interactions
    (task_id, token, full_id, dedupe_key, protocol, remote_addr, method, path, query, headers, body, raw, occurred_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
ON CONFLICT (task_id, dedupe_key) DO NOTHING`,
		taskID, utf8Clean(it.Token), utf8Clean(it.FullID), utf8Clean(it.DedupeKey),
		utf8Clean(it.Protocol), utf8Clean(it.RemoteAddress), utf8Clean(it.Method),
		utf8Clean(it.Path), utf8Clean(it.Query), headers, utf8Clean(it.Body),
		utf8Clean(it.Raw), occurred)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	_, _ = d.Exec(`
DELETE FROM oob_interactions
WHERE task_id=$1 AND id NOT IN (
    SELECT id FROM oob_interactions WHERE task_id=$1 ORDER BY id DESC LIMIT $2
)`, taskID, maxInteractionsPerTask)
	return nil
}

func cleanOOBHeaders(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return map[string]string{}
	}
	clean := make(map[string]string, len(headers))
	for key, value := range headers {
		clean[utf8Clean(key)] = utf8Clean(value)
	}
	return clean
}

func (d *DB) UnreadOOBInteractions(taskID int64, token string, limit int) ([]*OOBInteraction, error) {
	rows, err := d.Query(`
SELECT id, task_id, token, full_id, protocol, remote_addr, method, path, query, headers, body, raw, occurred_at, created_at
FROM oob_interactions
WHERE task_id=$1 AND token=$2 AND delivered_at IS NULL
ORDER BY id
LIMIT $3`, taskID, token, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*OOBInteraction
	for rows.Next() {
		it := &OOBInteraction{}
		var headers []byte
		var occurred sql.NullTime
		if err := rows.Scan(&it.ID, &it.TaskID, &it.Token, &it.FullID, &it.Protocol, &it.RemoteAddress,
			&it.Method, &it.Path, &it.Query, &headers, &it.Body, &it.Raw, &occurred, &it.CreatedAt); err != nil {
			return nil, err
		}
		if len(headers) > 0 {
			_ = json.Unmarshal(headers, &it.Headers)
		}
		if it.Headers == nil {
			it.Headers = map[string]string{}
		}
		if occurred.Valid {
			it.OccurredAt = occurred.Time
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// MarkOOBInteractionsDelivered marks callbacks as consumed. A transaction keeps
// the per-row updates atomic and avoids depending on driver-specific array types.
func (d *DB) MarkOOBInteractionsDelivered(taskID int64, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, id := range ids {
		if _, err := tx.Exec(`UPDATE oob_interactions SET delivered_at=now() WHERE task_id=$1 AND id=$2 AND delivered_at IS NULL`, taskID, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListOOBInteractions returns recent callback records across all tasks, newest
// first. It is a read-only business history; delivered_at is intentionally not
// filtered because oob_poll only controls agent delivery, not UI visibility.
func (d *DB) ListOOBInteractions(limit int) ([]*OOBInteractionRecord, error) {
	if limit <= 0 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT i.id, i.task_id, i.token, i.full_id, i.protocol, i.remote_addr, i.method, i.path, i.query,
       i.headers, LEFT(i.body, 4096), i.occurred_at, i.created_at,
       COALESCE(t.url, ''), COALESCE(t.note, '')
FROM oob_interactions i
LEFT JOIN oob_tokens t ON t.task_id = i.task_id AND t.token = i.token
ORDER BY i.id DESC
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*OOBInteractionRecord, 0)
	for rows.Next() {
		record := &OOBInteractionRecord{}
		var headers []byte
		var occurred sql.NullTime
		if err := rows.Scan(
			&record.ID, &record.TaskID, &record.Token, &record.FullID, &record.Protocol,
			&record.RemoteAddress, &record.Method, &record.Path, &record.Query,
			&headers, &record.Body, &occurred, &record.CreatedAt,
			&record.URL, &record.Note,
		); err != nil {
			return nil, err
		}
		if len(headers) > 0 {
			_ = json.Unmarshal(headers, &record.Headers)
		}
		if record.Headers == nil {
			record.Headers = map[string]string{}
		}
		if occurred.Valid {
			record.OccurredAt = occurred.Time
		}
		out = append(out, record)
	}
	return out, rows.Err()
}
