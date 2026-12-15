//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// T80, the M13a listeners clauses of FS-133 and FS-148. The registered merge runs over two EvsWorld
// stores. The viewer refreshes through a fixture asker. The host's refusal of non-clients
// and the real restricted Hello run in the root package's TestListenersAskRestricted tests.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	Fs133ListenersMergeClause  = RegisterClause("FS-133", "", "listeners merge", Fs133ListenersMerge)
	Fs148ListenersAnswerClause = RegisterClause("FS-148", "", "listeners answer", Fs148ListenersAnswer)
)

// One device's publishable list, its own view kept separate.
func fsListenersFile(net *Net, device sidecar.Id, port uint32) ([]byte, error) {
	return sidecar.MarshalListenersFile(&protocol.ListenersFile{
		V: sidecar.ListenersFileVersion, Sidecar: device.Bytes(), Updated: net.Clock().Now().UnixMilli(),
		Entries: []*protocol.ListenersEntry{{
			Kind:  protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET,
			Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: port, Bind: "0.0.0.0",
		}},
	}, sidecar.DefaultListenersSettings())
}

// Each repo has its own engine, log, group, reader and writer beside the migrating device.
// The Net owns the shared clock, process hooks, Redis scripts and faults. The listeners repo's files are versionless,
// which only a network in the format2 gate writes (§26.6), so the instance and every device run format 2.
func newFsListenersRepo(net *Net, instance string, other string) *EvsWorld {
	settings := DefaultEvsWorldSettings()
	settings.Kind = protocol.RepoKind_REPO_KIND_LISTENERS
	settings.Instances = []string{instance}
	settings.LbTries = 1
	settings.Devices = []*EvsWorldDeviceSettings{
		{Name: "writerA", Instances: settings.Instances, Writer: true, Format2: true},
		{Name: other, Instances: settings.Instances, Writer: true, Format2: true},
		{Name: "reader", Instances: settings.Instances, Format2: true},
	}
	settings.Format2 = DefaultEvsWorldFormat2Settings()
	settings.InstanceFormats = map[string]uint32{instance: sidecar.EvsRepoFormat2}
	return NewEvsWorld(net, settings)
}

// FS-133's union: writer A moves its own file once, B's stays on the island, C's at the destination stands.
func Fs133ListenersMerge(net *Net) *Schedule {
	source := newFsListenersRepo(net, "evsSource", "writerB")
	destination := newFsListenersRepo(net, "evsDest", "writerC")
	writer := destination.Device("writerA")
	source.NetworkId, source.MemberId = destination.NetworkId, destination.MemberId
	source.Device("writerA").Signer = writer.Signer
	source.Device("writerA").ClientId = writer.ClientId
	mine := writer.Signer.SidecarId
	other := source.Device("writerB").Signer.SidecarId
	held := destination.Device("writerC").Signer.SidecarId
	files := map[sidecar.Id][]byte{}
	publish := func(world *EvsWorld, name string, port uint32) func(context.Context, *Net) error {
		return func(ctx context.Context, net *Net) error {
			id := world.Device(name).Signer.SidecarId
			file, err := fsListenersFile(net, id, port)
			if err != nil {
				return err
			}
			if err := world.Write(name, sidecar.ListenersFilePath(id), file)(ctx, net); err != nil {
				return err
			}
			files[id] = file
			return nil
		}
	}
	merge := func(ctx context.Context, net *Net) error {
		const kind = protocol.RepoKind_REPO_KIND_LISTENERS
		handler := sidecar.StorageMerges().Lookup(kind)
		if handler == nil {
			return errors.New("no listeners merge registered")
		}
		args := &sidecar.StorageMergeArgs{
			MigrationId: sidecar.NewId(), Kind: kind, Source: source.Device("writerA").Repo,
			Destination: writer.Repo, Store: sidecartest.NewFakeStore().Root(), Settings: sidecar.DefaultStorageMergeSettings(),
		}
		for attempt := range 2 {
			result, err := handler(ctx, args)
			if err != nil {
				return err
			}
			if result == nil || result.Written != 1-attempt {
				return fmt.Errorf("listeners merge attempt %d: %+v", attempt+1, result)
			}
		}
		return nil
	}
	// A listeners repo takes no generic view (sidecar.ErrListenersRepoViewNotBuilt), so each world's reader reads the
	// named slots: the source keeps writerA's and writerB's, and the destination holds writerA's and writerC's alone.
	check := func(ctx context.Context, net *Net) error {
		holds := func(world *EvsWorld, ids ...sidecar.Id) error {
			for _, id := range ids {
				var content bytes.Buffer
				info, err := world.Device("reader").Repo.ReadHead(ctx, &sidecar.EvsReadArgs{
					Path: sidecar.ListenersFilePath(id), Fresh: true,
				}, &content)
				if err != nil {
					return err
				}
				if info.SignerSidecarId != id || !bytes.Equal(content.Bytes(), files[id]) {
					return errors.New("a listeners file changed signer or content")
				}
			}
			return nil
		}
		if err := holds(source, mine, other); err != nil {
			return err
		}
		if err := holds(destination, mine, held); err != nil {
			return err
		}
		var content bytes.Buffer
		_, err := destination.Device("reader").Repo.ReadHead(ctx, &sidecar.EvsReadArgs{
			Path: sidecar.ListenersFilePath(other), Fresh: true,
		}, &content)
		if !errors.Is(err, sidecar.ErrEvsPathAbsent) {
			return fmt.Errorf("writerB's file in the destination: %v", err)
		}
		return nil
	}
	return &Schedule{
		Id: "FS-133 listeners merge",
		Steps: []*Step{
			{Actor: "writerA", Action: source.Setup},
			{Actor: "writerA", Action: destination.setupRepo},
			{Actor: "writerA", Action: publish(source, "writerA", 5432)},
			{Actor: "writerB", Action: publish(source, "writerB", 80)},
			{Actor: "writerC", Action: publish(destination, "writerC", 443)},
			{Actor: "writerA", Action: merge},
			{Actor: "reader", Action: check},
		},
		Check: []Invariant{source.NoAlarms(), destination.NoAlarms()},
	}
}

// The viewer's island has no shared files and no admission of the other island's device.
type fsListenersIsland struct {
	network, viewer, host sidecar.Id
	net                   *Net
	address               netip.Addr
}

func (self *fsListenersIsland) Config(context.Context, sidecar.Id) (*sidecar.ListenersViewConfig, error) {
	return &sidecar.ListenersViewConfig{NetworkId: self.network, Island: true, Devices: []*sidecar.ListenersViewDevice{{SidecarId: self.viewer}}}, nil
}

func (self *fsListenersIsland) Read(context.Context, []sidecar.Id) (sidecar.Id, []*sidecar.ListenersFileRead, error) {
	return sidecar.Id{}, nil, sidecar.ErrListenersRepoNoState
}

func (self *fsListenersIsland) Lease(func()) (func(), error) {
	return nil, sidecar.ErrListenersRepoNoState
}

const fs148ListenersReply = "listeners.ask.reply"

// The viewer has reserved this ask. Hold the file at the point where returning it lets Refresh publish it.
func (self *fsListenersIsland) Ask(ctx context.Context, hostId sidecar.Id, includeOwnView bool) (*protocol.ListenersResult, error) {
	if hostId != self.host || includeOwnView {
		return nil, errors.New("the island viewer asked the wrong host or requested its own view")
	}
	file, err := fsListenersFile(self.net, self.host, 5432)
	if err != nil {
		return nil, err
	}
	host, err := sidecar.CommunityBridgeAddress(self.network, self.host, 0)
	if err != nil {
		return nil, err
	}
	value := sidecar.CommunityBridgeBlock(self.network).GetAddress() | host
	self.address = netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)})
	result := &protocol.ListenersResult{
		File:      file,
		AskerView: &protocol.ListenersAskerView{OverlayAddress: self.address.String(), PrivateName: "Tablet.Home.Example"},
		OwnViewEntries: []*protocol.ListenersEntry{{
			Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
			Port: 6379, OwnView: protocol.ListenersOwnView_LISTENERS_OWN_VIEW_HIDDEN,
		}},
	}
	self.net.Barriers().Hit(fs148ListenersReply, hostId.String())
	return result, nil
}

// FS-148. First take a live answer and close its last view. Then let the explorer order another
// answer against closing and reopening that same viewer. No answer survives the view that asked.
func Fs148ListenersAnswer(net *Net) *Schedule {
	island := &fsListenersIsland{network: fs148Id("listeners network"), viewer: fs148Id("viewer"), host: fs148Id("host"), net: net}
	var viewer *sidecar.ListenersViewer
	var closeView func()
	// The two actors share the driver's baton. The viewer alone advances the generation.
	generation, answered := 1, 0
	open := func(ctx context.Context, net *Net) error {
		var err error
		if viewer == nil {
			viewer, err = sidecar.NewListenersViewer(&sidecar.ListenersViewerArgs{
				ViewerId: func() (sidecar.Id, bool) { return island.viewer, true },
				Network:  island, Files: island, Ask: island, Clock: net.Clock(),
			})
			if err != nil {
				return err
			}
		}
		closeView, err = viewer.Open(func() {})
		return err
	}
	closeLast := func(context.Context, *Net) error {
		closeView()
		generation += 1
		return nil
	}
	check := func(ctx context.Context) error {
		if viewer == nil {
			return nil
		}
		view, err := viewer.List(ctx)
		if err != nil {
			return err
		}
		routes, err := viewer.AskedRoutes(ctx)
		if err != nil {
			return err
		}
		if answered != generation {
			if len(view.Devices) != 1 || view.Devices[0].SidecarId != island.viewer || len(routes) != 0 {
				return errors.New("an island host or route stood without an answer")
			}
			return nil
		}
		if len(routes) != 1 || routes[0].SidecarId != island.host || routes[0].Address != island.address {
			return errors.New("the held answer did not give exactly its checked route")
		}
		for _, device := range view.Devices {
			if device.SidecarId == island.host && device.AskedLive && device.Address == island.address && device.PrivateName == "tablet.home.example" &&
				len(device.Entries) == 1 && device.Entries[0].Entry.GetPort() == 5432 {
				return nil
			}
		}
		return errors.New("the held answer showed other than the file and asker_view")
	}
	refresh := func(ctx context.Context, net *Net) error {
		requested := generation
		if err := viewer.Refresh(ctx, island.host); err != nil {
			return err
		}
		answered = requested
		// Check a winning reply here, before a close in the same step can erase it.
		return check(ctx)
	}
	return &Schedule{
		Id: "FS-148 listeners answer",
		Steps: []*Step{
			{Actor: "viewer", Action: open},
			{Actor: "host", Action: refresh},
			{Actor: "viewer", Action: closeLast},
			{Actor: "viewer", Action: open},
			{Actor: "host", Action: refresh, Await: fs148ListenersReply, AwaitSkip: 1},
			// Release and Action queue together before either actor takes the baton.
			{Actor: "viewer", Release: []string{fs148ListenersReply}, Action: func(ctx context.Context, net *Net) error {
				if err := closeLast(ctx, net); err != nil {
					return err
				}
				return open(ctx, net)
			}},
			{Actor: "host", Join: true},
			{Actor: "viewer", Action: closeLast},
		},
		Check: []Invariant{
			NewInvariant("only a held listeners answer supplies a checked route", func(ctx context.Context, oracle *Oracle) error {
				return check(ctx)
			}),
		},
	}
}
