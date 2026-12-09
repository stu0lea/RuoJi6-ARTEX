package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/reportenhance"
)

type docxJob struct {
	state string
	path  string
	err   string
}

var (
	docxJobs   = map[string]*docxJob{}
	docxJobsMu sync.Mutex
)

func (s *Server) startDocxReport(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	jobKey := "task-" + taskID

	docxJobsMu.Lock()
	if j, ok := docxJobs[jobKey]; ok && j.state == "running" {
		docxJobsMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"state": "running"})
		return
	}
	docxJobs[jobKey] = &docxJob{state: "running"}
	docxJobsMu.Unlock()

	go func() {
		jobPath := filepath.Join(s.m.dir, "tasks", taskID, "report.docx")
		data, err := s.generateDocx(taskID)
		docxJobsMu.Lock()
		defer docxJobsMu.Unlock()
		if err != nil {
			docxJobs[jobKey].state = "failed"
			docxJobs[jobKey].err = err.Error()
			log.Printf("[report] task %s docx failed: %v", taskID, err)
			return
		}
		if err := os.MkdirAll(filepath.Dir(jobPath), 0o755); err != nil {
			docxJobs[jobKey].state = "failed"
			docxJobs[jobKey].err = err.Error()
			return
		}
		if err := os.WriteFile(jobPath, data, 0o644); err != nil {
			docxJobs[jobKey].state = "failed"
			docxJobs[jobKey].err = err.Error()
			return
		}
		docxJobs[jobKey].state = "done"
		docxJobs[jobKey].path = jobPath
		log.Printf("[report] task %s docx done: %s (%d bytes)", taskID, jobPath, len(data))
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"state": "running"})
}

func (s *Server) generateDocx(taskID string) ([]byte, error) {
	task := s.m.ResolveTask(taskID)
	if task == nil {
		return nil, fmt.Errorf("task not found")
	}
	fs, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: taskID}, nil)
	if err != nil {
		return nil, err
	}
	stage, err := os.MkdirTemp("", "artex-task-docx-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	// Freeze bindings and copy packets so the report embeds per-step evidence
	// even if the live store is cleaned concurrently.
	if err = s.evidenceStore().StageFindingsExport(context.Background(), fs, stage, true); err != nil {
		return nil, err
	}
	workspaceDir := filepath.Join(s.m.dir, "tasks", taskID)
	return reportenhance.Generate(context.Background(),
		reportenhance.GenerateOptions{
			TaskDesc: task.Description,
			Date:     time.Now().Format("2006年1月2日"),
			Inline:   packetInline(stage),
		},
		fs, workspaceDir)
}

func (s *Server) docxStatus(w http.ResponseWriter, r *http.Request) {
	jobKey := "task-" + r.PathValue("id")
	docxJobsMu.Lock()
	j, ok := docxJobs[jobKey]
	docxJobsMu.Unlock()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"state": "idle"})
		return
	}
	resp := map[string]any{"state": j.state}
	if j.err != "" {
		resp["error"] = j.err
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) downloadDocx(w http.ResponseWriter, r *http.Request) {
	jobKey := "task-" + r.PathValue("id")
	docxJobsMu.Lock()
	j, ok := docxJobs[jobKey]
	docxJobsMu.Unlock()
	if !ok || j.state != "done" {
		writeErr(w, http.StatusNotFound, "report not ready")
		return
	}
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"task-%s-report.docx\"", r.PathValue("id")))
	http.ServeFile(w, r, j.path)
}
