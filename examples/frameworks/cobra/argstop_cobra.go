package agentcobra

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

const (
	ContractSchemaV1 = "https://argstop.dev/contract/v1"
	IntentSchemaV1   = "https://argstop.dev/intent/v1"
	ExitConfirmation = 82
)

type Effect string

const (
	Read   Effect = "read"
	Write  Effect = "write"
	Delete Effect = "delete"
	Admin  Effect = "admin"
)

type Reversibility string

const (
	Yes     Reversibility = "yes"
	Partial Reversibility = "partial"
	No      Reversibility = "no"
)

type Spec struct {
	Effect               Effect
	Reversible           Reversibility
	Idempotent           *bool
	RequiresConfirmation bool
	StaticNet            []string
	HostHandles          []string
	State                func(cmd *cobra.Command, args []string) (string, error)
}

var registry = map[*cobra.Command]Spec{}

func Bind(cmd *cobra.Command, spec Spec) {
	registry[cmd] = spec
}

func ExportContract(root *cobra.Command) (map[string]any, error) {
	commands := map[string]any{}
	var walk func(cmd *cobra.Command, prefix string)
	walk = func(cmd *cobra.Command, prefix string) {
		if spec, ok := registry[cmd]; ok && len(cmd.Commands()) == 0 {
			nets := make([]map[string]any, 0, len(spec.StaticNet))
			for _, ep := range spec.StaticNet {
				nets = append(nets, map[string]any{"kind": "static", "endpoint": ep})
			}
			entry := map[string]any{
				"effect":     string(spec.Effect),
				"reversible": string(spec.Reversible),
				"net":        nets,
			}
			if spec.RequiresConfirmation {
				entry["requires_confirmation"] = true
				entry["plan"] = map[string]any{"mode": "native", "args": []string{"AGENT_PLAN=1"}}
			}
			if len(spec.HostHandles) > 0 {
				entry["credentials"] = map[string]any{"host_handles": spec.HostHandles}
			}
			commands[prefix] = entry
		}
		for _, child := range cmd.Commands() {
			if child.Name() == "help" || child.Name() == "completion" {
				continue
			}
			next := child.Name()
			if prefix != "" {
				next = prefix + "." + next
			}
			walk(child, next)
		}
	}
	walk(root, "")

	ver := root.Version
	if ver == "" {
		ver = "0.1.0"
	}
	return map[string]any{
		"schema_version":   ContractSchemaV1,
		"tool":             root.Name(),
		"contract_version": ver,
		"commands":         commands,
	}, nil
}

func Install(root *cobra.Command) {
	var dumpContract bool
	root.PersistentFlags().BoolVar(&dumpContract, "argstop-contract", false, "Print Argstop v1 contract JSON")

	prevPreRun := root.PersistentPreRunE
	root.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		if dumpContract {
			doc, err := ExportContract(root)
			if err != nil {
				return err
			}
			raw, err := json.MarshalIndent(doc, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			os.Exit(0)
		}
		if prevPreRun != nil {
			if err := prevPreRun(cmd, args); err != nil {
				return err
			}
		}
		spec, ok := registry[cmd]
		if !ok {
			return nil
		}
		stateFP := "stateless"
		if spec.State != nil {
			var err error
			stateFP, err = spec.State(cmd, args)
			if err != nil {
				return err
			}
		}
		sum := sha256.Sum256([]byte(strings.Join(os.Args, "\x00") + "|" + stateFP))
		token := hex.EncodeToString(sum[:])[:16]

		if os.Getenv("AGENT_PLAN") == "1" {
			intent := map[string]any{
				"schema_version":    IntentSchemaV1,
				"tool":              root.Name(),
				"command":           cmd.Name(),
				"effect":            string(spec.Effect),
				"reversible":        string(spec.Reversible),
				"idempotent":        spec.Effect == Read,
				"argv":              os.Args,
				"state_fingerprint": stateFP,
				"token":             token,
			}
			raw, _ := json.MarshalIndent(intent, "", "  ")
			fmt.Println(string(raw))
			os.Exit(0)
		}
		if os.Getenv("AGENT_MODE") == "1" && spec.RequiresConfirmation {
			if os.Getenv("AGENT_CONFIRM") == "" {
				fmt.Fprintln(os.Stderr, `{"code":"confirmation_required","retryable":false,"remediation":"supply AGENT_CONFIRM ApprovalGrant v1 from broker"}`)
				os.Exit(ExitConfirmation)
			}
		}
		return nil
	}
}
