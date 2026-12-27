// Second implementations that the root's formats are held to, kept out of the root (D-REPO-2): go-git, the git codec's
// oracle (§22.6), in git_oracle_test.go and git_porcelain_oracle_test.go, and FI-9's oracle's (QD-861), holding
// sidecartest/fault's own git parse equal to go-git's, in fi9_go_git_test.go; and the key ladder and the deliveries'
// AAD (§10.5), written again from the design's text in ladder_test.go.
//
// Test only, and a nested module so these peers cannot raise consumers' versions (D-REPO-2). Nothing
// outside this module imports it.
package mlsinterop
