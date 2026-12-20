// gui_gtk.cpp - Linux GUI (GTK 3). Built as the separate `sep-gui` executable so the
// CLI stays a small, fully static binary. Uses the system GTK at runtime.
#include "gui_core.h"
#include "fileops.h"
#include "app_icon_svg.h"
#include "gradient_css.h"
#include <gtk/gtk.h>
#include <algorithm>
#include <atomic>
#include <string>
#include <thread>
#include <vector>

using namespace sep;

namespace {

struct App {
    GtkWidget *win, *list_view, *count_lbl, *combo, *radio_same, *radio_diff, *radios_row;
    GtkWidget *key_row, *key_status, *pwd_row, *pwd, *pwd2_row, *pwd2, *out_entry;
    GtkWidget *btn_enc, *btn_dec, *progress, *status;
    GtkListStore* store;
    std::vector<std::string> files;
    Bytes key;
    std::atomic<bool> busy{false};
    guint status_timer = 0;
} A;

const char* kItems[] = {
    "Double Layer: SEP + AES (Key + Password)",
    "Double Layer: SEP + AES (Password Only)",
    "SEP Only (Key File)",
    "SEP Only (Password)",
    "AES-256-GCM Only (Password)",
    "SEP2 Strong: ChaCha20-Poly1305",
    "SEP2 Strong: HMAC-SHA256 CTR",
    "SEP2 Strong: AES-256-GCM",
};

Strategy currentStrategy() {
    int sel = gtk_combo_box_get_active(GTK_COMBO_BOX(A.combo));
    bool diff = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(A.radio_diff));
    if (guiIndexIsSep2(sel)) return Strategy::Sep2;
    switch (sel) {
        case 0: return Strategy::Both;
        case 1: return diff ? Strategy::BothPwdDiff : Strategy::BothPwdSame;
        case 2: return Strategy::SepKey;
        case 3: return Strategy::SepPwd;
        default: return Strategy::AesPwd;
    }
}

void setStatus(const std::string& msg, bool err);

void updateCredUI() {
    Strategy s = currentStrategy();
    int sel = gtk_combo_box_get_active(GTK_COMBO_BOX(A.combo));
    gtk_widget_set_visible(A.radios_row, sel == 1);
    gtk_widget_set_visible(A.key_row, strategyNeedsKey(s));
    gtk_widget_set_visible(A.pwd_row, strategyNeedsPassword(s));
    gtk_widget_set_visible(A.pwd2_row, strategyNeedsPassword2(s));
}

void refreshList() {
    gtk_list_store_clear(A.store);
    for (auto& f : A.files) {
        GtkTreeIter it;
        gtk_list_store_append(A.store, &it);
        std::string dir = fs::dirNameOnly(f);
        gtk_list_store_set(A.store, &it, 0, fs::fileNameOnly(f).c_str(), 1, dir.c_str(), 2,
                           guicore::humanSize(fs::fileSize(f)).c_str(), -1);
    }
    std::string t = std::to_string(A.files.size()) + (A.files.size() == 1 ? " file selected" : " files selected");
    gtk_label_set_text(GTK_LABEL(A.count_lbl), A.files.empty() ? "No files selected" : t.c_str());
}

void addPath(const std::string& p) {
    for (auto& f : guicore::expandPath(p)) {
        bool dup = false;
        for (auto& e : A.files) if (e == f) dup = true;
        if (!dup) A.files.push_back(f);
    }
}

gboolean clearStatus(gpointer) {
    gtk_label_set_text(GTK_LABEL(A.status), "");
    A.status_timer = 0;
    return G_SOURCE_REMOVE;
}

void setStatus(const std::string& msg, bool err) {
    gtk_label_set_text(GTK_LABEL(A.status), msg.c_str());
    GtkStyleContext* c = gtk_widget_get_style_context(A.status);
    gtk_style_context_remove_class(c, "ok");
    gtk_style_context_remove_class(c, "err");
    gtk_style_context_add_class(c, err ? "err" : "ok");
    if (A.status_timer) g_source_remove(A.status_timer);
    A.status_timer = g_timeout_add_seconds(8, clearStatus, nullptr);
}

std::vector<std::string> chooseFiles(const char* title, GtkFileChooserAction action, bool multi) {
    std::vector<std::string> out;
    GtkFileChooserNative* d = gtk_file_chooser_native_new(title, GTK_WINDOW(A.win), action, "_Select", "_Cancel");
    gtk_file_chooser_set_select_multiple(GTK_FILE_CHOOSER(d), multi);
    if (gtk_native_dialog_run(GTK_NATIVE_DIALOG(d)) == GTK_RESPONSE_ACCEPT) {
        GSList* l = gtk_file_chooser_get_filenames(GTK_FILE_CHOOSER(d));
        for (GSList* i = l; i; i = i->next) { out.push_back(static_cast<char*>(i->data)); g_free(i->data); }
        g_slist_free(l);
    }
    g_object_unref(d);
    return out;
}

void onAddFiles(GtkButton*, gpointer) { for (auto& p : chooseFiles("Add files", GTK_FILE_CHOOSER_ACTION_OPEN, true)) addPath(p); refreshList(); }
void onAddFolder(GtkButton*, gpointer) { for (auto& p : chooseFiles("Add folder", GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER, true)) addPath(p); refreshList(); }
void onClear(GtkButton*, gpointer) { A.files.clear(); refreshList(); }
void onRemove(GtkButton*, gpointer) {
    GtkTreeSelection* sel = gtk_tree_view_get_selection(GTK_TREE_VIEW(A.list_view));
    GList* rows = gtk_tree_selection_get_selected_rows(sel, nullptr);
    std::vector<int> idx;
    for (GList* r = rows; r; r = r->next) idx.push_back(gtk_tree_path_get_indices(static_cast<GtkTreePath*>(r->data))[0]);
    g_list_free_full(rows, reinterpret_cast<GDestroyNotify>(gtk_tree_path_free));
    std::sort(idx.rbegin(), idx.rend());
    for (int i : idx) if (i >= 0 && i < static_cast<int>(A.files.size())) A.files.erase(A.files.begin() + i);
    refreshList();
}

void setKeyStatus() {
    if (A.key.empty()) gtk_label_set_text(GTK_LABEL(A.key_status), "No key loaded");
    else gtk_label_set_text(GTK_LABEL(A.key_status), "1024-byte key loaded");
}

void onLoadKey(GtkButton*, gpointer) {
    auto p = chooseFiles("Load key file", GTK_FILE_CHOOSER_ACTION_OPEN, false);
    if (p.empty()) return;
    try { A.key = decodeKeyFile(fs::readWholeFile(p[0])); setKeyStatus(); }
    catch (const std::exception& e) { A.key.clear(); setKeyStatus(); setStatus(e.what(), true); }
}

void onGenKey(GtkButton*, gpointer) {
    GtkFileChooserNative* d = gtk_file_chooser_native_new("Save new key file", GTK_WINDOW(A.win),
                                                           GTK_FILE_CHOOSER_ACTION_SAVE, "_Save", "_Cancel");
    gtk_file_chooser_set_do_overwrite_confirmation(GTK_FILE_CHOOSER(d), TRUE);
    gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(d), "key.sep");
    if (gtk_native_dialog_run(GTK_NATIVE_DIALOG(d)) == GTK_RESPONSE_ACCEPT) {
        char* f = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(d));
        try {
            Bytes k = randomBytes(REQUIRED_KEY_LENGTH);
            fs::writeWholeFile(f, encodeKeyFile(k));
            A.key = k; setKeyStatus();
            setStatus(std::string("Key saved to ") + f + " and loaded.", false);
        } catch (const std::exception& e) { setStatus(e.what(), true); }
        g_free(f);
    }
    g_object_unref(d);
}

void onBrowseOut(GtkButton*, gpointer) {
    auto p = chooseFiles("Output folder", GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER, false);
    if (!p.empty()) gtk_entry_set_text(GTK_ENTRY(A.out_entry), p[0].c_str());
}

struct Done { int ok, failed; std::string err; };
struct Prog { int done, total; };

gboolean uiProgress(gpointer d) {
    auto* p = static_cast<Prog*>(d);
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(A.progress), p->total ? double(p->done) / p->total : 0);
    delete p;
    return G_SOURCE_REMOVE;
}
gboolean uiDone(gpointer d) {
    auto* r = static_cast<Done*>(d);
    gtk_widget_set_visible(A.progress, FALSE);
    gtk_widget_set_sensitive(A.btn_enc, TRUE);
    gtk_widget_set_sensitive(A.btn_dec, TRUE);
    A.busy = false;
    std::string m = "Done: " + std::to_string(r->ok) + " succeeded";
    if (r->failed) m += ", " + std::to_string(r->failed) + " failed (" + r->err + ")";
    setStatus(m, r->failed > 0);
    delete r;
    return G_SOURCE_REMOVE;
}

void startJob(bool decrypt) {
    if (A.busy) return;
    if (A.files.empty()) { setStatus("Add at least one file first.", true); return; }
    Strategy s = currentStrategy();
    Credentials c;
    c.password = gtk_entry_get_text(GTK_ENTRY(A.pwd));
    c.password2 = gtk_entry_get_text(GTK_ENTRY(A.pwd2));
    c.keyBytes = A.key; // always passed: SEP2 files are detected on decrypt whatever is selected
    c.sep2Suite = guiSep2SuiteForIndex(gtk_combo_box_get_active(GTK_COMBO_BOX(A.combo)));
    try { validateCredentials(s, c); } catch (const std::exception& e) { setStatus(e.what(), true); return; }
    std::string out = gtk_entry_get_text(GTK_ENTRY(A.out_entry));
    auto files = A.files;
    A.busy = true;
    gtk_widget_set_sensitive(A.btn_enc, FALSE);
    gtk_widget_set_sensitive(A.btn_dec, FALSE);
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(A.progress), 0);
    gtk_widget_set_visible(A.progress, TRUE);
    std::thread([=]() {
        auto r = guicore::runJob(files, decrypt, s, c, out, [](int d, int t) { g_idle_add(uiProgress, new Prog{d, t}); });
        g_idle_add(uiDone, new Done{r.ok, r.failed, r.lastError});
    }).detach();
}
void onEncrypt(GtkButton*, gpointer) { startJob(false); }
void onDecrypt(GtkButton*, gpointer) { startJob(true); }
void onCombo(GtkComboBox*, gpointer) { updateCredUI(); }
void onRadio(GtkToggleButton*, gpointer) { updateCredUI(); }

void onDrop(GtkWidget*, GdkDragContext* ctx, gint, gint, GtkSelectionData* data, guint, guint time, gpointer) {
    gchar** uris = gtk_selection_data_get_uris(data);
    if (uris) {
        for (gchar** u = uris; *u; u++) {
            gchar* f = g_filename_from_uri(*u, nullptr, nullptr);
            if (f) { addPath(f); g_free(f); }
        }
        g_strfreev(uris);
        refreshList();
    }
    gtk_drag_finish(ctx, TRUE, FALSE, time);
}

GtkWidget* lbl(const char* t, const char* cls = nullptr) {
    GtkWidget* l = gtk_label_new(t);
    gtk_widget_set_halign(l, GTK_ALIGN_START);
    if (cls) gtk_style_context_add_class(gtk_widget_get_style_context(l), cls);
    return l;
}
GtkWidget* btn(const char* t, GCallback cb, const char* cls = nullptr) {
    GtkWidget* b = gtk_button_new_with_label(t);
    g_signal_connect(b, "clicked", cb, nullptr);
    if (cls) gtk_style_context_add_class(gtk_widget_get_style_context(b), cls);
    return b;
}
GtkWidget* card(GtkWidget* parent_box, const char* title, GtkWidget** body) {
    GtkWidget* f = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_style_context_add_class(gtk_widget_get_style_context(f), "card");
    if (title) gtk_box_pack_start(GTK_BOX(f), lbl(title, "card-title"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(parent_box), f, FALSE, FALSE, 0);
    *body = f;
    return f;
}
GtkWidget* hbox(int sp = 8) { return gtk_box_new(GTK_ORIENTATION_HORIZONTAL, sp); }
GtkWidget* vbox(int sp = 4) { return gtk_box_new(GTK_ORIENTATION_VERTICAL, sp); }

void applyCss() {
    std::string css = std::string(
        "window.sep { background-image: ") + kGradientCss + "; color: #e8edf8; }\n" +
        R"(
.sep label { color: #a0acc4; }
.sep button label { color: inherit; }
.sep .title { color: #e8edf8; font-size: 20px; font-weight: 700; }
.sep .tagline { color: #6e7688; font-size: 11px; }
.sep .card { background: rgba(10,14,28,0.62); border: 1px solid #222e42; border-radius: 14px; padding: 14px 16px; }
.sep .card-title { color: #e8edf8; font-weight: 600; }
.sep .field-label { color: #a0acc4; font-size: 11px; }
.sep entry, .sep combobox button.combo, .sep combobox box button {
  background: #0d0d1a; color: #e8edf8; border: 1px solid #3c4252; border-radius: 6px; padding: 5px 8px; box-shadow: none; }
.sep entry:focus { border-color: #00c8ff; }
.sep treeview { background: #0d0d1a; color: #e8edf8; }
.sep treeview header button { background: #101426; color: #a0acc4; border: none; border-bottom: 1px solid #222e42; border-radius: 0; padding: 4px 8px; }
.sep treeview:selected { background: #0b3a4d; color: #e8edf8; }
.sep scrolledwindow { border: 1px solid #3c4252; border-radius: 6px; }
.sep button { background: #0d1a24; color: #82e0ff; border: 1px solid #00c8ff; border-radius: 8px; padding: 5px 14px; box-shadow: none; background-image: none; }
.sep button:hover { background: #12242f; }
.sep button.muted { background: #1a1a20; color: #e8edf8; border-color: #3c4252; }
.sep button.danger { background: #28121a; color: #ff8c96; border-color: #ff4455; }
.sep button.primary { background: #00c8ff; color: #000; font-weight: 700; padding: 11px 14px; }
.sep button.primary:hover { background: #33d4ff; }
.sep button.big { padding: 11px 14px; font-weight: 600; }
.sep button:disabled { background: #16161a; color: #646872; border-color: #32323a; }
.sep radio { background: #0d0d1a; border: 1px solid #6e7688; min-width: 14px; min-height: 14px; }
.sep radio:checked { background: #00c8ff; border-color: #00c8ff; }
.sep radiobutton label { color: #e8edf8; }
.sep progressbar trough { background: #0d0d1a; min-height: 8px; border-radius: 4px; }
.sep progressbar progress { background: #00c8ff; min-height: 8px; border-radius: 4px; }
.sep .ok { color: #00ff88; }
.sep .err { color: #ff4455; }
)";
    GtkCssProvider* p = gtk_css_provider_new();
    gtk_css_provider_load_from_data(p, css.c_str(), -1, nullptr);
    gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), GTK_STYLE_PROVIDER(p), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(p);
}

GdkPixbuf* loadIcon(int size) {
    GInputStream* in = g_memory_input_stream_new_from_data(kAppIconSvg, sizeof(kAppIconSvg) - 1, nullptr);
    GdkPixbuf* pb = gdk_pixbuf_new_from_stream_at_scale(in, size, size, TRUE, nullptr, nullptr);
    g_object_unref(in);
    return pb; // null if no SVG loader is installed: the UI just omits the logo
}

void activate(GtkApplication* app, gpointer) {
    A.win = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(A.win), "SEP Encryptor");
    gtk_window_set_default_size(GTK_WINDOW(A.win), 780, -1);
    gtk_window_set_resizable(GTK_WINDOW(A.win), FALSE);
    gtk_style_context_add_class(gtk_widget_get_style_context(A.win), "sep");
    g_object_set(gtk_settings_get_default(), "gtk-application-prefer-dark-theme", TRUE, nullptr); // dark title bar
    applyCss();
    if (GdkPixbuf* ic = loadIcon(128)) { gtk_window_set_icon(GTK_WINDOW(A.win), ic); g_object_unref(ic); }

    GtkWidget* root = vbox(12);
    gtk_container_set_border_width(GTK_CONTAINER(root), 16);
    gtk_container_add(GTK_CONTAINER(A.win), root);

    // header
    GtkWidget* hd = hbox(12);
    if (GdkPixbuf* ic = loadIcon(40)) { gtk_box_pack_start(GTK_BOX(hd), gtk_image_new_from_pixbuf(ic), FALSE, FALSE, 0); g_object_unref(ic); }
    GtkWidget* ht = vbox(0);
    gtk_box_pack_start(GTK_BOX(ht), lbl("SEP Encryptor", "title"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(ht), lbl("SEP1 + AES-256-GCM  |  compatible with the web app", "tagline"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hd), ht, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(root), hd, FALSE, FALSE, 0);

    // files card
    GtkWidget *body;
    card(root, nullptr, &body);
    GtkWidget* top = hbox();
    gtk_box_pack_start(GTK_BOX(top), lbl("Files", "card-title"), TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(top), btn("Clear", G_CALLBACK(onClear), "danger"), FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(top), btn("Remove", G_CALLBACK(onRemove), "muted"), FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(top), btn("Add Folder...", G_CALLBACK(onAddFolder)), FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(top), btn("Add Files...", G_CALLBACK(onAddFiles)), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), top, FALSE, FALSE, 0);
    A.store = gtk_list_store_new(3, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    A.list_view = gtk_tree_view_new_with_model(GTK_TREE_MODEL(A.store));
    const char* cols[] = { "Name", "Location", "Size" };
    for (int i = 0; i < 3; i++) {
        GtkCellRenderer* r = gtk_cell_renderer_text_new();
        if (i == 1) g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_START, nullptr);
        GtkTreeViewColumn* c = gtk_tree_view_column_new_with_attributes(cols[i], r, "text", i, nullptr);
        gtk_tree_view_column_set_resizable(c, TRUE);
        gtk_tree_view_column_set_expand(c, i < 2);
        if (i == 0) gtk_tree_view_column_set_min_width(c, 220);
        gtk_tree_view_append_column(GTK_TREE_VIEW(A.list_view), c);
    }
    gtk_tree_selection_set_mode(gtk_tree_view_get_selection(GTK_TREE_VIEW(A.list_view)), GTK_SELECTION_MULTIPLE);
    GtkWidget* sw = gtk_scrolled_window_new(nullptr, nullptr);
    gtk_widget_set_size_request(sw, -1, 150);
    gtk_container_add(GTK_CONTAINER(sw), A.list_view);
    gtk_box_pack_start(GTK_BOX(body), sw, TRUE, TRUE, 0);
    A.count_lbl = lbl("No files selected", "field-label");
    gtk_box_pack_start(GTK_BOX(body), A.count_lbl, FALSE, FALSE, 0);

    // encryption card
    card(root, "Encryption", &body);
    gtk_box_pack_start(GTK_BOX(body), lbl("Strategy", "field-label"), FALSE, FALSE, 0);
    A.combo = gtk_combo_box_text_new();
    for (auto* it : kItems) gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(A.combo), it);
    gtk_combo_box_set_active(GTK_COMBO_BOX(A.combo), kGuiSep2FirstIndex);
    g_signal_connect(A.combo, "changed", G_CALLBACK(onCombo), nullptr);
    gtk_box_pack_start(GTK_BOX(body), A.combo, FALSE, FALSE, 0);

    A.radios_row = hbox(18);
    A.radio_same = gtk_radio_button_new_with_label(nullptr, "Same password for both layers");
    A.radio_diff = gtk_radio_button_new_with_label_from_widget(GTK_RADIO_BUTTON(A.radio_same), "Different password per layer");
    g_signal_connect(A.radio_same, "toggled", G_CALLBACK(onRadio), nullptr);
    gtk_box_pack_start(GTK_BOX(A.radios_row), A.radio_same, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(A.radios_row), A.radio_diff, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), A.radios_row, FALSE, FALSE, 0);

    A.key_row = vbox(4);
    gtk_box_pack_start(GTK_BOX(A.key_row), lbl("Key file (.sep)", "field-label"), FALSE, FALSE, 0);
    GtkWidget* kr = hbox();
    gtk_box_pack_start(GTK_BOX(kr), btn("Load Key...", G_CALLBACK(onLoadKey)), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(kr), btn("Generate Key...", G_CALLBACK(onGenKey)), FALSE, FALSE, 0);
    A.key_status = lbl("No key loaded", "field-label");
    gtk_box_pack_start(GTK_BOX(kr), A.key_status, FALSE, FALSE, 6);
    gtk_box_pack_start(GTK_BOX(A.key_row), kr, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), A.key_row, FALSE, FALSE, 0);

    A.pwd_row = vbox(4);
    gtk_box_pack_start(GTK_BOX(A.pwd_row), lbl("Password", "field-label"), FALSE, FALSE, 0);
    A.pwd = gtk_entry_new(); gtk_entry_set_visibility(GTK_ENTRY(A.pwd), FALSE);
    gtk_box_pack_start(GTK_BOX(A.pwd_row), A.pwd, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), A.pwd_row, FALSE, FALSE, 0);

    A.pwd2_row = vbox(4);
    gtk_box_pack_start(GTK_BOX(A.pwd2_row), lbl("AES layer password", "field-label"), FALSE, FALSE, 0);
    A.pwd2 = gtk_entry_new(); gtk_entry_set_visibility(GTK_ENTRY(A.pwd2), FALSE);
    gtk_box_pack_start(GTK_BOX(A.pwd2_row), A.pwd2, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), A.pwd2_row, FALSE, FALSE, 0);

    // output card
    card(root, "Output", &body);
    gtk_box_pack_start(GTK_BOX(body), lbl("Output folder (blank = alongside source)", "field-label"), FALSE, FALSE, 0);
    GtkWidget* orow = hbox();
    A.out_entry = gtk_entry_new();
    gtk_box_pack_start(GTK_BOX(orow), A.out_entry, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(orow), btn("Browse...", G_CALLBACK(onBrowseOut)), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), orow, FALSE, FALSE, 0);

    // actions
    GtkWidget* act = hbox(12);
    gtk_box_set_homogeneous(GTK_BOX(act), TRUE);
    A.btn_enc = btn("Encrypt", G_CALLBACK(onEncrypt), "primary");
    A.btn_dec = btn("Decrypt", G_CALLBACK(onDecrypt), "big");
    gtk_box_pack_start(GTK_BOX(act), A.btn_enc, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(act), A.btn_dec, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(root), act, FALSE, FALSE, 0);
    A.progress = gtk_progress_bar_new();
    gtk_box_pack_start(GTK_BOX(root), A.progress, FALSE, FALSE, 0);
    A.status = lbl("");
    gtk_box_pack_start(GTK_BOX(root), A.status, FALSE, FALSE, 0);

    // drag and drop
    GtkTargetEntry te = { const_cast<char*>("text/uri-list"), 0, 0 };
    gtk_drag_dest_set(A.win, GTK_DEST_DEFAULT_ALL, &te, 1, GDK_ACTION_COPY);
    g_signal_connect(A.win, "drag-data-received", G_CALLBACK(onDrop), nullptr);

    gtk_widget_show_all(A.win);
    gtk_widget_set_visible(A.progress, FALSE);
    updateCredUI();
}

} // namespace

int main(int argc, char** argv) {
    std::vector<std::string> initial;
    for (int i = 1; i < argc; i++) initial.push_back(argv[i]);
    GtkApplication* app = gtk_application_new("io.github.proelectriccoder.sep", G_APPLICATION_NON_UNIQUE);
    g_signal_connect(app, "activate", G_CALLBACK(activate), nullptr);
    // Files passed on the command line (e.g. from a file manager "Open with") are added once the window exists.
    g_signal_connect_after(app, "activate", G_CALLBACK(+[](GApplication*, gpointer d) {
        for (auto& p : *static_cast<std::vector<std::string>*>(d)) addPath(p);
        refreshList();
    }), &initial);
    char* fake[] = { argv[0], nullptr };
    int fakeArgc = 1;
    int rc = g_application_run(G_APPLICATION(app), fakeArgc, fake);
    g_object_unref(app);
    return rc;
}
