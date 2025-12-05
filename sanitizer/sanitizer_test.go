package sanitizer_test

import (
	"strings"
	"testing"

	"github.com/sammcj/mermaid-check/ast"
	"github.com/sammcj/mermaid-check/sanitizer"
)

func TestSanitizeFlowchart(t *testing.T) {
	flowchart := &ast.Flowchart{
		Type: "flowchart",
		Statements: []ast.Statement{
			&ast.NodeDef{ID: "A", Label: "Safe Node"},
			&ast.NodeDef{ID: "B", Label: "<script>alert('XSS')</script>Malicious Node"},
			&ast.Link{From: "A", To: "B", Label: "<b>Bold Link</b>"},
			&ast.Subgraph{
				Title: "<img src=x onerror=alert(1)>Subgraph",
				Statements: []ast.Statement{
					&ast.NodeDef{ID: "C", Label: "Nested <a href='javascript:alert(1)'>Link</a>"},
				},
			},
		},
	}

	sanitizer.Sanitize(flowchart, nil)

	// Check Node A
	nodeA := flowchart.Statements[0].(*ast.NodeDef)
	if nodeA.Label != "Safe Node" {
		t.Errorf("Expected 'Safe Node', got '%s'", nodeA.Label)
	}

	// Check Node B (Script removed)
	nodeB := flowchart.Statements[1].(*ast.NodeDef)
	if nodeB.Label != "Malicious Node" { // UGCPolicy strips <script> entirely
		t.Errorf("Expected 'Malicious Node', got '%s'", nodeB.Label)
	}

	// Check Link (Bold preserved)
	link := flowchart.Statements[2].(*ast.Link)
	if link.Label != "<b>Bold Link</b>" {
		t.Errorf("Expected '<b>Bold Link</b>', got '%s'", link.Label)
	}

	// Check Subgraph Title (img removed or sanitized)
	subgraph := flowchart.Statements[3].(*ast.Subgraph)
	// UGCPolicy allows img but strips onerror. So we expect <img src="x">Subgraph or similar.
	// We definitely want to ensure onerror is gone.
	if strings.Contains(subgraph.Title, "onerror") {
		t.Errorf("Expected no onerror in Subgraph title, got '%s'", subgraph.Title)
	}
	if !strings.Contains(subgraph.Title, "Subgraph") {
		t.Errorf("Expected 'Subgraph' in title, got '%s'", subgraph.Title)
	}

	// Check Nested Node
	nestedNode := subgraph.Statements[0].(*ast.NodeDef)
	// UGCPolicy sanitizes href javascript. It typically removes the href attribute or the whole tag if it's unsafe.
	if strings.Contains(nestedNode.Label, "javascript:") {
		t.Errorf("Expected no javascript, got '%s'", nestedNode.Label)
	}
}

func TestSanitizeSequence(t *testing.T) {
	seq := &ast.SequenceDiagram{
		Type: "sequence",
		Statements: []ast.SeqStmt{
			&ast.Participant{ID: "Alice", Alias: "<b>Alice</b>"},
			&ast.Participant{ID: "Bob", Alias: "<script>alert('Bob')</script>"},
			&ast.Message{From: "Alice", To: "Bob", Text: "Hello <iframe src='malware'></iframe>"},
			&ast.Note{Text: "Note <style>body{display:none}</style>"},
		},
	}

	sanitizer.Sanitize(seq, nil)

	alice := seq.Statements[0].(*ast.Participant)
	if alice.Alias != "<b>Alice</b>" {
		t.Errorf("Expected '<b>Alice</b>', got '%s'", alice.Alias)
	}

	bob := seq.Statements[1].(*ast.Participant)
	if bob.Alias != "" {
		t.Errorf("Expected empty string, got '%s'", bob.Alias)
	}

	msg := seq.Statements[2].(*ast.Message)
	if msg.Text != "Hello " {
		t.Errorf("Expected 'Hello ', got '%s'", msg.Text)
	}

	note := seq.Statements[3].(*ast.Note)
	if note.Text != "Note " {
		t.Errorf("Expected 'Note ', got '%s'", note.Text)
	}
}

func TestSanitizeClass(t *testing.T) {
	cls := &ast.ClassDiagram{
		Type: "class",
		Statements: []ast.ClassStmt{
			&ast.Relationship{Label: "<script>alert(1)</script>"},
			&ast.ClassNote{Text: "Safe <b>Note</b>"},
		},
	}

	sanitizer.Sanitize(cls, nil)

	rel := cls.Statements[0].(*ast.Relationship)
	if rel.Label != "" {
		t.Errorf("Expected empty string, got '%s'", rel.Label)
	}

	note := cls.Statements[1].(*ast.ClassNote)
	if note.Text != "Safe <b>Note</b>" {
		t.Errorf("Expected 'Safe <b>Note</b>', got '%s'", note.Text)
	}
}
