package sanitizer

import (
	"github.com/microcosm-cc/bluemonday"
	"github.com/sammcj/mermaid-check/ast"
)

// Sanitize sanitizes the given diagram using the provided policy.
// If policy is nil, bluemonday.UGCPolicy() is used.
// The diagram is modified in place (where applicable for pointers).
func Sanitize(diagram ast.Diagram, policy *bluemonday.Policy) ast.Diagram {
	if policy == nil {
		policy = bluemonday.UGCPolicy()
	}

	switch d := diagram.(type) {
	case *ast.Flowchart:
		sanitizeFlowchart(d, policy)
	case *ast.SequenceDiagram:
		sanitizeSequence(d, policy)
	case *ast.ClassDiagram:
		sanitizeClass(d, policy)
	}

	return diagram
}

func sanitizeFlowchart(f *ast.Flowchart, p *bluemonday.Policy) {
	for i, stmt := range f.Statements {
		switch s := stmt.(type) {
		case *ast.NodeDef:
			s.Label = p.Sanitize(s.Label)
			f.Statements[i] = s
		case *ast.Link:
			s.Label = p.Sanitize(s.Label)
			f.Statements[i] = s
		case *ast.Subgraph:
			sanitizeSubgraph(s, p)
			f.Statements[i] = s
		}
	}
}

func sanitizeSubgraph(s *ast.Subgraph, p *bluemonday.Policy) {
	s.Title = p.Sanitize(s.Title)
	for i, stmt := range s.Statements {
		switch subStmt := stmt.(type) {
		case *ast.NodeDef:
			subStmt.Label = p.Sanitize(subStmt.Label)
			s.Statements[i] = subStmt
		case *ast.Link:
			subStmt.Label = p.Sanitize(subStmt.Label)
			s.Statements[i] = subStmt
		case *ast.Subgraph:
			sanitizeSubgraph(subStmt, p)
			s.Statements[i] = subStmt
		}
	}
}

func sanitizeSequence(s *ast.SequenceDiagram, p *bluemonday.Policy) {
	for i, stmt := range s.Statements {
		sanitizeSequenceStatement(stmt, p, i, s.Statements)
	}
}

func sanitizeSequenceStatement(stmt ast.SeqStmt, p *bluemonday.Policy, index int, slice []ast.SeqStmt) {
	switch s := stmt.(type) {
	case *ast.Participant:
		s.Alias = p.Sanitize(s.Alias)
		slice[index] = s
	case *ast.Message:
		s.Text = p.Sanitize(s.Text)
		slice[index] = s
	case *ast.Note:
		s.Text = p.Sanitize(s.Text)
		slice[index] = s
	case *ast.Loop:
		s.Label = p.Sanitize(s.Label)
		for j, loopStmt := range s.Statements {
			sanitizeSequenceStatement(loopStmt, p, j, s.Statements)
		}
		slice[index] = s
	case *ast.Alt:
		for j := range s.Conditions {
			s.Conditions[j].Label = p.Sanitize(s.Conditions[j].Label)
			for k, altStmt := range s.Conditions[j].Statements {
				sanitizeSequenceStatement(altStmt, p, k, s.Conditions[j].Statements)
			}
		}
		slice[index] = s
	case *ast.Opt:
		s.Label = p.Sanitize(s.Label)
		for j, optStmt := range s.Statements {
			sanitizeSequenceStatement(optStmt, p, j, s.Statements)
		}
		slice[index] = s
	case *ast.Par:
		for j := range s.Branches {
			s.Branches[j].Label = p.Sanitize(s.Branches[j].Label)
			for k, parStmt := range s.Branches[j].Statements {
				sanitizeSequenceStatement(parStmt, p, k, s.Branches[j].Statements)
			}
		}
		slice[index] = s
	case *ast.Critical:
		s.Label = p.Sanitize(s.Label)
		for j, critStmt := range s.Statements {
			sanitizeSequenceStatement(critStmt, p, j, s.Statements)
		}
		for j := range s.Options {
			s.Options[j].Label = p.Sanitize(s.Options[j].Label)
			for k, optStmt := range s.Options[j].Statements {
				sanitizeSequenceStatement(optStmt, p, k, s.Options[j].Statements)
			}
		}
		slice[index] = s
	case *ast.Break:
		s.Label = p.Sanitize(s.Label)
		for j, breakStmt := range s.Statements {
			sanitizeSequenceStatement(breakStmt, p, j, s.Statements)
		}
		slice[index] = s
	case *ast.Box:
		s.Label = p.Sanitize(s.Label)
		for j := range s.Participants {
			s.Participants[j].Alias = p.Sanitize(s.Participants[j].Alias)
		}
		slice[index] = s
	}
}

func sanitizeClass(c *ast.ClassDiagram, p *bluemonday.Policy) {
	for i, stmt := range c.Statements {
		switch s := stmt.(type) {
		case *ast.Relationship:
			s.Label = p.Sanitize(s.Label)
			c.Statements[i] = s
		case *ast.ClassNote:
			s.Text = p.Sanitize(s.Text)
			c.Statements[i] = s
		}
	}
}
