package antpathmatcher

import "testing"

func TestMatchBasic(t *testing.T) {
	m := New()
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"/com/t?st.jsp", "/com/test.jsp", true},
		{"/com/t?st.jsp", "/com/tast.jsp", true},
		{"/com/*.jsp", "/com/test.jsp", true},
		{"/com/*.jsp", "/com/test.txt", false},
		{"/com/**/test.jsp", "/com/test.jsp", true},
		{"/com/**/test.jsp", "/com/x/y/test.jsp", true},
		{"/org/**/servlet/bla.jsp", "/org/springframework/servlet/bla.jsp", true},
		{"/org/**/servlet/bla.jsp", "/org/servlet/bla.jsp", true},
		{"/org/**/servlet/bla.jsp", "/org/springframework/testing/servlet/bla.jsp", true},
		{"/org/**/servlet/bla.jsp", "/org/springframework/testing/bla.jsp", false},
	}
	for _, tc := range cases {
		if got := m.Match(tc.pattern, tc.path); got != tc.want {
			t.Fatalf("pattern=%q path=%q got=%v want=%v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

func TestMatchVariables(t *testing.T) {
	m := New()
	vars, err := m.ExtractUriTemplateVariables("/com/{filename:\\w+}.jsp", "/com/test.jsp")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if vars["filename"] != "test" {
		t.Fatalf("filename=%q", vars["filename"])
	}
}

func TestMatchPath(t *testing.T) {
	if !MatchPath("/foo/bar", "/foo/*") {
		t.Fatalf("expected match")
	}
	if MatchPath("/foo/bar/baz", "/foo/*") {
		t.Fatalf("unexpected match")
	}
}
