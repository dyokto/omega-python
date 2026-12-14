// Members of the readers group may read documents in the public folder.
@id("readers-read-public")
permit (principal in Group::"readers", action == Action::"read", resource in Folder::"public");

@id("alice-writes")
permit (principal == User::"alice", action == Action::"write", resource);

@id("nobody-deletes")
forbid (principal, action == Action::"delete", resource);

// The workload the e2e agent maps the test process to may read the report.
@id("app-reads-report")
permit (
  principal == Spiffe::"spiffe://omega.local/py/app",
  action == Action::"read",
  resource == Doc::"report"
);
