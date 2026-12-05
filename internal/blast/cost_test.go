package blast

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// chain is the graph that cost the most for its size: p0 → p1 → … → p(n-1),
// every edge a pivot and the last principal an admin, so every principal
// reaches every later one and every path is as long as it can be.
func chain(n int) *Graph {
	g := &Graph{Principals: make([]Principal, n), Edges: make([]Edge, 0, n-1)}
	for i := 0; i < n; i++ {
		g.Principals[i] = Principal{ID: fmt.Sprintf("aws:role/p%05d", i), Kind: "role", Provider: "aws"}
		if i > 0 {
			g.Edges = append(g.Edges, Edge{From: g.Principals[i-1].ID, To: g.Principals[i].ID, Kind: CanAssume, Via: "trust"})
		}
	}
	g.Principals[n-1].Admin = true
	return g
}

// TestTheLargestAcceptedGraphIsAnalysedInBoundedWork proves the analysis is
// bounded by its own rules and not by the document it is sent. The route takes
// a graph of up to 20,000 principals from anybody who may read the audit
// trail. Before the 2026-12 review a chain of 1,000 took four seconds and the
// cost grew with the cube of the length: 20,000 would have been hours of one
// core and gigabytes of memory, for one request. Now it is a fraction of a
// second, and it reports what is within MaxHops of an admin.
func TestTheLargestAcceptedGraphIsAnalysedInBoundedWork(t *testing.T) {
	g := chain(20000)
	start := time.Now()
	findings, truncated, err := g.FindingsLimited(MaxFindings)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("a chain of the largest accepted size: %v", err)
	}
	// The MaxHops principals nearest the admin reach it; nobody further does.
	if len(findings) != MaxHops || truncated {
		t.Fatalf("%d findings (truncated %v), want the %d principals within MaxHops of the admin", len(findings), truncated, MaxHops)
	}
	for _, f := range findings {
		if len(f.Path) == 0 || len(f.Path) > MaxHops {
			t.Fatalf("a path of %d hops: %s -> %s", len(f.Path), f.Source, f.Target)
		}
	}
	// Generous: it takes well under a second, and the race detector is slow.
	if elapsed > 30*time.Second {
		t.Fatalf("took %s: the analysis is not bounded", elapsed)
	}
	t.Logf("20,000 principals in a chain: %d findings in %s", len(findings), elapsed.Round(time.Millisecond))
}

// TestADenseGraphIsRefusedNotWorkedOn proves the other half: a graph in which
// everything reaches everything, inside the accepted size, is refused once its
// work budget is spent instead of being worked on for as long as it takes.
func TestADenseGraphIsRefusedNotWorkedOn(t *testing.T) {
	const n, fan = 3000, 33 // about 100,000 edges, the route's own limit
	g := &Graph{Principals: make([]Principal, n)}
	for i := 0; i < n; i++ {
		g.Principals[i] = Principal{ID: fmt.Sprintf("aws:role/d%05d", i), Kind: "role", Provider: "aws"}
	}
	for i := 0; i < n; i++ {
		for k := 1; k <= fan; k++ {
			g.Edges = append(g.Edges, Edge{From: g.Principals[i].ID, To: g.Principals[(i+k)%n].ID, Kind: CanAssume})
		}
	}
	start := time.Now()
	_, _, err := g.FindingsLimited(MaxFindings)
	if !errors.Is(err, ErrTooCostly) {
		t.Fatalf("a dense graph: err = %v, want ErrTooCostly", err)
	}
	if elapsed := time.Since(start); elapsed > 30*time.Second {
		t.Fatalf("took %s to refuse", elapsed)
	}
	// One source in the same graph is still answered, since the budget is per
	// analysis: everything within MaxHops of it, each hop reaching fan further.
	if reach, err := g.BlastRadius(g.Principals[0].ID); err != nil || len(reach) != MaxHops*fan {
		t.Fatalf("BlastRadius of one source = %d reached, err %v; want the %d within MaxHops", len(reach), err, MaxHops*fan)
	}
}

// TestFindingsAreCutAtTheLimitTheSameWayEveryTime proves a result cut short
// says so and is the same result on every run.
func TestFindingsAreCutAtTheLimitTheSameWayEveryTime(t *testing.T) {
	g := &Graph{Principals: []Principal{{ID: "aws:role/admin", Kind: "role", Provider: "aws", Admin: true}}}
	for i := 0; i < 20; i++ {
		id := fmt.Sprintf("aws:user/u%02d", 19-i) // deliberately not in sorted order
		g.Principals = append(g.Principals, Principal{ID: id, Kind: "user", Provider: "aws"})
		g.Edges = append(g.Edges, Edge{From: id, To: "aws:role/admin", Kind: CanAssume})
	}
	first, truncated, err := g.FindingsLimited(5)
	if err != nil || !truncated || len(first) != 5 {
		t.Fatalf("limited to 5: %d findings, truncated %v, err %v", len(first), truncated, err)
	}
	for i := 0; i < 5; i++ {
		again, _, _ := g.FindingsLimited(5)
		if !reflect.DeepEqual(first, again) {
			t.Fatal("the same graph cut at the same limit gave a different result")
		}
	}
	all, truncated, err := g.FindingsLimited(MaxFindings)
	if err != nil || truncated || len(all) != 20 {
		t.Fatalf("unlimited: %d findings, truncated %v, err %v; want all 20", len(all), truncated, err)
	}
}
