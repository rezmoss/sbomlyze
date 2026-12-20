package tui

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/rezmoss/sbomlyze/internal/analysis"
	"github.com/rezmoss/sbomlyze/internal/sbom"
	"github.com/rezmoss/sbomlyze/internal/textsafe"
)

type viewMode int

const (
	listView viewMode = iota
	detailView
	jsonView
	searchView
	filterView
	helpView
	exportView
)

type ComponentItem struct {
	component sbom.Component // sanitized, for display
	original  sbom.Component // as parsed, for export
	index     int
}

func (i ComponentItem) Title() string {
	version := i.component.Version
	if version == "" {
		version = "(no version)"
	}
	return fmt.Sprintf("%s %s", i.component.Name, dimStyle.Render(version))
}

func (i ComponentItem) Description() string {
	var parts []string
	if i.component.PURL != "" {
		// Extract type from PURL
		if strings.HasPrefix(i.component.PURL, "pkg:") {
			purlParts := strings.SplitN(i.component.PURL[4:], "/", 2)
			if len(purlParts) > 0 {
				return fmt.Sprintf("Type: %s", purlParts[0])
			}
		}
	}
	if len(i.component.Licenses) > 0 {
		parts = append(parts, fmt.Sprintf("License: %s", i.component.Licenses[0]))
	}
	if len(i.component.Dependencies) > 0 {
		parts = append(parts, fmt.Sprintf("Deps: %d", len(i.component.Dependencies)))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " | ")
}

func (i ComponentItem) FilterValue() string {
	return i.component.Name + " " + i.component.PURL + " " + strings.Join(i.component.Licenses, " ")
}

type Model struct {
	components    []sbom.Component
	filteredComps []sbom.Component
	list          list.Model
	viewport      viewport.Model
	textInput     textinput.Model
	mode          viewMode
	selected      int
	selectedComp  sbom.Component
	exportComp    sbom.Component // unsanitized selectedComp
	originals     []sbom.Component
	warnings      []string // parse warnings; inventory incomplete
	width         int
	height        int
	searchQuery   string
	filterType    string
	stats         analysis.Stats
	sbomInfo      sbom.SBOMInfo
	ready         bool
	quitting      bool
	exportMsg     string // Message to show after export (success/error)
}

type keyMap struct {
	Up       key.Binding
	Down     key.Binding
	Enter    key.Binding
	Back     key.Binding
	Quit     key.Binding
	Search   key.Binding
	Filter   key.Binding
	Help     key.Binding
	ClearAll key.Binding
	JSON     key.Binding
}

var keys = keyMap{
	Up: key.NewBinding(
		key.WithKeys("up", "k"),
		key.WithHelp("↑/k", "up"),
	),
	Down: key.NewBinding(
		key.WithKeys("down", "j"),
		key.WithHelp("↓/j", "down"),
	),
	Enter: key.NewBinding(
		key.WithKeys("enter"),
		key.WithHelp("enter", "select"),
	),
	Back: key.NewBinding(
		key.WithKeys("esc", "backspace"),
		key.WithHelp("esc", "back"),
	),
	Quit: key.NewBinding(
		key.WithKeys("q", "ctrl+c"),
		key.WithHelp("q", "quit"),
	),
	Search: key.NewBinding(
		key.WithKeys("/"),
		key.WithHelp("/", "search"),
	),
	Filter: key.NewBinding(
		key.WithKeys("t"),
		key.WithHelp("t", "filter type"),
	),
	Help: key.NewBinding(
		key.WithKeys("?"),
		key.WithHelp("?", "help"),
	),
	ClearAll: key.NewBinding(
		key.WithKeys("c"),
		key.WithHelp("c", "clear filters"),
	),
	JSON: key.NewBinding(
		key.WithKeys("j"),
		key.WithHelp("j", "view JSON"),
	),
}

// NewModel creates the TUI model.
func NewModel(comps []sbom.Component, stats analysis.Stats, info sbom.SBOMInfo, warnings []string) Model {
	originals := slices.Clone(comps)
	sort.SliceStable(originals, func(i, j int) bool { return originals[i].Name < originals[j].Name })
	// display copy escaped; originals kept for export
	sorted := textsafe.Copy(originals)
	stats = textsafe.Copy(stats)
	info = textsafe.Copy(info)
	warnings = textsafe.Copy(warnings)
	items := make([]list.Item, len(sorted))
	for i, c := range sorted {
		items[i] = ComponentItem{component: c, original: originals[i], index: i}
	}

	delegate := list.NewDefaultDelegate()

	delegate.Styles.SelectedTitle = lipgloss.NewStyle().
		Foreground(lipgloss.Color("#F5F5F5")).
		Background(lipgloss.Color("#7C3AED")).
		Bold(true).
		Padding(0, 1)

	delegate.Styles.SelectedDesc = lipgloss.NewStyle().
		Foreground(lipgloss.Color("#A5B4FC")).
		Background(lipgloss.Color("#7C3AED")).
		Padding(0, 1)

	delegate.Styles.NormalTitle = lipgloss.NewStyle().
		Foreground(lipgloss.Color("#CDD6F4")).
		Padding(0, 1)

	delegate.Styles.NormalDesc = lipgloss.NewStyle().
		Foreground(lipgloss.Color("#6C7086")).
		Padding(0, 1)

	delegate.Styles.DimmedTitle = lipgloss.NewStyle().
		Foreground(lipgloss.Color("#6C7086")).
		Padding(0, 1)

	delegate.Styles.DimmedDesc = lipgloss.NewStyle().
		Foreground(lipgloss.Color("#45475A")).
		Padding(0, 1)

	l := list.New(items, delegate, 0, 0)
	l.Title = ""
	l.SetShowStatusBar(false)
	l.SetFilteringEnabled(true)
	l.SetShowHelp(false)
	l.SetShowTitle(false)

	l.Styles.NoItems = lipgloss.NewStyle().
		Foreground(lipgloss.Color("#6C7086")).
		Padding(1, 2)

	ti := textinput.New()
	ti.Placeholder = "Type to search..."
	ti.CharLimit = 100
	ti.Width = 40
	ti.PromptStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#7C3AED"))
	ti.TextStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#CDD6F4"))
	ti.PlaceholderStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#6C7086"))
	ti.Cursor.Style = lipgloss.NewStyle().Foreground(lipgloss.Color("#06B6D4"))

	vp := viewport.New(0, 0)

	return Model{
		components:    sorted,
		filteredComps: sorted,
		list:          l,
		viewport:      vp,
		textInput:     ti,
		mode:          listView,
		stats:         stats,
		sbomInfo:      info,
		originals:     originals,
		warnings:      warnings,
	}
}

func (m Model) Init() tea.Cmd {
	return nil
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height

		headerHeight := 1
		if m.searchQuery != "" || m.filterType != "" {
			headerHeight = 2 // Extra line for filter status
		}
		footerHeight := 1
		contentHeight := msg.Height - headerHeight - footerHeight - 1

		m.list.SetSize(msg.Width, contentHeight)
		m.viewport.Width = msg.Width - 2
		m.viewport.Height = contentHeight - 3 // Account for title bar in detail view
		m.ready = true
		return m, nil

	case tea.KeyMsg:
		if key.Matches(msg, keys.Quit) && m.mode != searchView && m.mode != filterView {
			m.quitting = true
			return m, tea.Quit
		}

		switch m.mode {
		case listView:
			switch {
			case key.Matches(msg, keys.Enter):
				if i, ok := m.list.SelectedItem().(ComponentItem); ok {
					m.selected = i.index
					m.selectedComp = i.component
					m.exportComp = i.original
					m.mode = detailView
					m.viewport.SetContent(m.renderComponentDetail(i.component))
					m.viewport.GotoTop()
				}
			case key.Matches(msg, keys.Search):
				m.mode = searchView
				m.textInput.SetValue("")
				m.textInput.Placeholder = "Search all fields..."
				m.textInput.Focus()
				return m, textinput.Blink
			case key.Matches(msg, keys.Filter):
				m.mode = filterView
				m.textInput.SetValue("")
				m.textInput.Placeholder = "Filter by type (npm, apk, golang, pypi...)"
				m.textInput.Focus()
				return m, textinput.Blink
			case key.Matches(msg, keys.Help):
				m.mode = helpView
				m.viewport.SetContent(m.renderHelp())
				m.viewport.GotoTop()
			case key.Matches(msg, keys.ClearAll):
				m.searchQuery = ""
				m.filterType = ""
				m.applyFilters()
			}

		case detailView:
			switch {
			case key.Matches(msg, keys.Back):
				m.mode = listView
				return m, nil
			case key.Matches(msg, keys.JSON):
				m.mode = jsonView
				m.viewport.SetContent(m.renderComponentJSON(m.selectedComp))
				m.viewport.GotoTop()
				return m, nil
			case msg.String() == "up", msg.String() == "k":
				m.viewport.ScrollUp(1)
			case msg.String() == "down", msg.String() == "j":
				m.viewport.ScrollDown(1)
			case msg.String() == "pgup", msg.String() == "pageup", msg.String() == "ctrl+u":
				m.viewport.HalfPageUp()
			case msg.String() == "pgdown", msg.String() == "pagedown", msg.String() == "ctrl+d":
				m.viewport.HalfPageDown()
			}
			return m, nil

		case jsonView:
			switch {
			case key.Matches(msg, keys.Back):
				m.mode = detailView
				m.exportMsg = "" // Clear any export message
				m.viewport.SetContent(m.renderComponentDetail(m.selectedComp))
				m.viewport.GotoTop()
				return m, nil
			case msg.String() == "d":
				m.mode = detailView
				m.exportMsg = "" // Clear any export message
				m.viewport.SetContent(m.renderComponentDetail(m.selectedComp))
				m.viewport.GotoTop()
				return m, nil
			case key.Matches(msg, keys.Enter):
				m.mode = exportView
				m.exportMsg = ""
				m.textInput.SetValue(suggestedExportName(m.selectedComp.Name))
				m.textInput.Placeholder = "Enter filename..."
				m.textInput.Focus()
				return m, textinput.Blink
			case msg.String() == "up", msg.String() == "k":
				m.viewport.ScrollUp(1)
			case msg.String() == "down", msg.String() == "j":
				m.viewport.ScrollDown(1)
			case msg.String() == "pgup", msg.String() == "pageup", msg.String() == "ctrl+u":
				m.viewport.HalfPageUp()
			case msg.String() == "pgdown", msg.String() == "pagedown", msg.String() == "ctrl+d":
				m.viewport.HalfPageDown()
			case msg.String() == "home", msg.String() == "g":
				m.viewport.GotoTop()
			case msg.String() == "end", msg.String() == "G":
				m.viewport.GotoBottom()
			}
			return m, nil

		case exportView:
			switch msg.String() {
			case "enter":
				filename := m.textInput.Value()
				if filename != "" {
					if !strings.HasSuffix(strings.ToLower(filename), ".json") {
						filename += ".json"
					}
					err := m.exportJSON(filename)
					if err != nil {
						m.exportMsg = "Error: " + err.Error()
					} else {
						m.exportMsg = "Exported to " + filename
					}
				}
				m.mode = jsonView
				m.textInput.Blur()
				return m, nil
			case "esc":
				m.mode = jsonView
				m.textInput.Blur()
				return m, nil
			default:
				m.textInput, cmd = m.textInput.Update(msg)
				cmds = append(cmds, cmd)
			}
			return m, tea.Batch(cmds...)

		case searchView, filterView:
			switch msg.String() {
			case "enter":
				if m.mode == searchView {
					m.searchQuery = m.textInput.Value()
				} else {
					m.filterType = m.textInput.Value()
				}
				m.applyFilters()
				m.mode = listView
				m.textInput.Blur()
			case "esc":
				m.mode = listView
				m.textInput.Blur()
			default:
				m.textInput, cmd = m.textInput.Update(msg)
				cmds = append(cmds, cmd)
			}
			return m, tea.Batch(cmds...)

		case helpView:
			if key.Matches(msg, keys.Back) || msg.String() == "?" {
				m.mode = listView
				return m, nil
			}
			return m, nil
		}
	}

	// Update list in list view
	if m.mode == listView {
		m.list, cmd = m.list.Update(msg)
		cmds = append(cmds, cmd)
	}

	return m, tea.Batch(cmds...)
}

func (m *Model) applyFilters() {
	var filtered, filteredOrig []sbom.Component

	for idx, c := range m.components {
		// Apply search filter
		if m.searchQuery != "" {
			query := strings.ToLower(m.searchQuery)
			searchable := strings.ToLower(c.Name + " " + c.PURL + " " + strings.Join(c.Licenses, " ") + " " + string(c.RawJSON))
			if !strings.Contains(searchable, query) {
				continue
			}
		}

		// Apply type filter
		if m.filterType != "" {
			typeFilter := strings.ToLower(m.filterType)
			pkgType := extractPkgType(c.PURL)
			if !strings.Contains(strings.ToLower(pkgType), typeFilter) {
				continue
			}
		}

		filtered = append(filtered, c)
		filteredOrig = append(filteredOrig, m.originals[idx])
	}

	m.filteredComps = filtered

	items := make([]list.Item, len(filtered))
	for i, c := range filtered {
		items[i] = ComponentItem{component: c, original: filteredOrig[i], index: i}
	}
	m.list.SetItems(items)
}

// plain file name from untrusted name, no dirs
func suggestedExportName(name string) string {
	safe := []rune(name)
	for i, r := range safe {
		ok := r == '.' || r == '-' || r == '_' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			safe[i] = '_'
		}
	}
	out := strings.TrimLeft(string(safe), ".")
	if out == "" {
		return "component"
	}
	return out
}

func extractPkgType(purl string) string {
	if strings.HasPrefix(purl, "pkg:") {
		if ptype, _, ok := strings.Cut(purl[4:], "/"); ok {
			return ptype
		}
	}
	return ""
}

func (m *Model) exportJSON(filename string) error {
	var jsonBytes []byte
	var err error

	if len(m.exportComp.RawJSON) > 0 {
		var raw interface{}
		if err = json.Unmarshal(m.exportComp.RawJSON, &raw); err == nil {
			jsonBytes, err = json.MarshalIndent(raw, "", "  ")
		}
	}

	if len(jsonBytes) == 0 || err != nil {
		jsonBytes, err = json.MarshalIndent(m.exportComp, "", "  ")
		if err != nil {
			return err
		}
	}

	// never overwrite existing file
	f, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s already exists", filename)
		}
		return err
	}
	if _, err := f.Write(jsonBytes); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Run starts the TUI.
func Run(comps []sbom.Component, stats analysis.Stats, info sbom.SBOMInfo, warnings []string) error {
	p := tea.NewProgram(
		NewModel(comps, stats, info, warnings),
		tea.WithAltScreen(),
	)

	_, err := p.Run()
	return err
}
