// gui_cocoa.mm - macOS GUI (AppKit). Built as the separate `sep-gui` executable that
// is packaged into SEP Encryptor.app; the CLI stays a small standalone binary.
#import <Cocoa/Cocoa.h>
#include "gui_core.h"
#include "fileops.h"
#include "gradient_css.h"
#include <string>
#include <vector>

using namespace sep;

static NSString* NS(const std::string& s) { return [NSString stringWithUTF8String:s.c_str()]; }
static std::string STD(NSString* s) { return s ? std::string([s UTF8String]) : std::string(); }

// ---- gradient background -------------------------------------------------
@interface GradientView : NSView
@end
@implementation GradientView
- (BOOL)isFlipped { return YES; }
- (void)drawRect:(NSRect)r {
    NSMutableArray* colors = [NSMutableArray array];
    size_t n = sizeof(kGradientStops) / sizeof(kGradientStops[0]);
    CGFloat locs[64];
    for (size_t i = 0; i < n; i++) {
        [colors addObject:[NSColor colorWithSRGBRed:kGradientStops[i].r / 255.0 green:kGradientStops[i].g / 255.0
                                               blue:kGradientStops[i].b / 255.0 alpha:1]];
        locs[i] = kGradientStops[i].t;
    }
    NSGradient* g = [[NSGradient alloc] initWithColors:colors atLocations:locs colorSpace:[NSColorSpace sRGBColorSpace]];
    [g drawInRect:self.bounds angle:45]; // top-left -> bottom-right in a flipped view
}
@end

@interface CardView : NSView
@end
@implementation CardView
- (void)drawRect:(NSRect)r {
    NSBezierPath* p = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds, 0.5, 0.5) xRadius:12 yRadius:12];
    [[NSColor colorWithSRGBRed:10 / 255.0 green:14 / 255.0 blue:28 / 255.0 alpha:0.62] setFill];
    [p fill];
    [[NSColor colorWithSRGBRed:34 / 255.0 green:46 / 255.0 blue:66 / 255.0 alpha:1] setStroke];
    [p stroke];
}
@end

// ---- controller -----------------------------------------------------------
@interface Controller : NSObject <NSTableViewDataSource, NSApplicationDelegate>
@property NSWindow* win;
@property NSTableView* table;
@property NSTextField *countLbl, *keyStatus, *outField, *status;
@property NSPopUpButton* combo;
@property NSButton *radioSame, *radioDiff, *btnEnc, *btnDec;
@property NSView *radiosRow, *keyRow, *pwdRow, *pwd2Row;
@property NSSecureTextField *pwd, *pwd2;
@property NSProgressIndicator* progress;
@property (nonatomic) std::vector<std::string>* files;
@property (nonatomic) Bytes* key;
@property BOOL busy;
@end

static NSTextField* label(NSString* t, CGFloat size, NSColor* c, BOOL bold) {
    NSTextField* l = [NSTextField labelWithString:t];
    l.font = bold ? [NSFont boldSystemFontOfSize:size] : [NSFont systemFontOfSize:size];
    l.textColor = c;
    return l;
}
static NSColor* C(int r, int g, int b) { return [NSColor colorWithSRGBRed:r / 255.0 green:g / 255.0 blue:b / 255.0 alpha:1]; }

@implementation Controller

- (instancetype)init {
    if ((self = [super init])) { _files = new std::vector<std::string>(); _key = new Bytes(); }
    return self;
}

- (Strategy)strategy {
    NSInteger sel = self.combo.indexOfSelectedItem;
    BOOL diff = self.radioDiff.state == NSControlStateValueOn;
    if (guiIndexIsSep2((int)sel)) return Strategy::Sep2;
    switch (sel) {
        case 0: return Strategy::Both;
        case 1: return diff ? Strategy::BothPwdDiff : Strategy::BothPwdSame;
        case 2: return Strategy::SepKey;
        case 3: return Strategy::SepPwd;
        default: return Strategy::AesPwd;
    }
}

- (void)updateCred {
    Strategy s = [self strategy];
    self.radiosRow.hidden = self.combo.indexOfSelectedItem != 1;
    self.keyRow.hidden = !strategyNeedsKey(s);
    self.pwdRow.hidden = !strategyNeedsPassword(s);
    self.pwd2Row.hidden = !strategyNeedsPassword2(s);
    [self.win layoutIfNeeded];
    [self.win setContentSize:self.win.contentView.fittingSize.width > 0 ? NSMakeSize(780, self.win.contentView.fittingSize.height) : self.win.contentView.frame.size];
}

- (void)setStatus:(NSString*)m error:(BOOL)err {
    self.status.stringValue = m;
    self.status.textColor = err ? C(255, 68, 85) : C(0, 255, 136);
}

- (void)refresh {
    [self.table reloadData];
    size_t n = self.files->size();
    self.countLbl.stringValue = n == 0 ? @"No files selected" : [NSString stringWithFormat:@"%zu file%s selected", n, n == 1 ? "" : "s"];
}

- (void)addPath:(NSString*)p {
    for (auto& f : guicore::expandPath(STD(p))) {
        bool dup = false;
        for (auto& e : *self.files) if (e == f) dup = true;
        if (!dup) self.files->push_back(f);
    }
}

- (NSInteger)numberOfRowsInTableView:(NSTableView*)t { return self.files->size(); }
- (id)tableView:(NSTableView*)t objectValueForTableColumn:(NSTableColumn*)c row:(NSInteger)r {
    const std::string& f = (*self.files)[r];
    if ([c.identifier isEqualToString:@"name"]) return NS(fs::fileNameOnly(f));
    if ([c.identifier isEqualToString:@"loc"]) return NS(fs::dirNameOnly(f));
    return NS(guicore::humanSize(fs::fileSize(f)));
}

- (NSArray<NSString*>*)pick:(BOOL)files dirs:(BOOL)dirs multi:(BOOL)multi {
    NSOpenPanel* p = [NSOpenPanel openPanel];
    p.canChooseFiles = files; p.canChooseDirectories = dirs; p.allowsMultipleSelection = multi;
    if ([p runModal] != NSModalResponseOK) return @[];
    NSMutableArray* out = [NSMutableArray array];
    for (NSURL* u in p.URLs) [out addObject:u.path];
    return out;
}

- (void)addFiles:(id)s { for (NSString* p in [self pick:YES dirs:NO multi:YES]) [self addPath:p]; [self refresh]; }
- (void)addFolder:(id)s { for (NSString* p in [self pick:NO dirs:YES multi:YES]) [self addPath:p]; [self refresh]; }
- (void)clearAll:(id)s { self.files->clear(); [self refresh]; }
- (void)removeSel:(id)s {
    NSIndexSet* is = self.table.selectedRowIndexes;
    for (NSInteger i = is.lastIndex; i != NSNotFound; i = [is indexLessThanIndex:i])
        if (i < (NSInteger)self.files->size()) self.files->erase(self.files->begin() + i);
    [self refresh];
}
- (void)comboChanged:(id)s { [self updateCred]; }
- (void)radioPicked:(NSButton*)b {
    self.radioSame.state = (b == self.radioSame) ? NSControlStateValueOn : NSControlStateValueOff;
    self.radioDiff.state = (b == self.radioDiff) ? NSControlStateValueOn : NSControlStateValueOff;
    [self updateCred];
}
- (void)keyState {
    self.keyStatus.stringValue = self.key->empty() ? @"No key loaded" : @"1024-byte key loaded";
}
- (void)loadKey:(id)s {
    NSArray* p = [self pick:YES dirs:NO multi:NO];
    if (!p.count) return;
    try { *self.key = decodeKeyFile(fs::readWholeFile(STD(p[0]))); }
    catch (const std::exception& e) { self.key->clear(); [self setStatus:NS(e.what()) error:YES]; }
    [self keyState];
}
- (void)genKey:(id)s {
    NSSavePanel* sp = [NSSavePanel savePanel];
    sp.nameFieldStringValue = @"key.sep";
    if ([sp runModal] != NSModalResponseOK) return;
    try {
        Bytes k = randomBytes(REQUIRED_KEY_LENGTH);
        fs::writeWholeFile(STD(sp.URL.path), encodeKeyFile(k));
        *self.key = k; [self keyState];
        [self setStatus:[NSString stringWithFormat:@"Key saved to %@ and loaded.", sp.URL.path] error:NO];
    } catch (const std::exception& e) { [self setStatus:NS(e.what()) error:YES]; }
}
- (void)browseOut:(id)s {
    NSArray* p = [self pick:NO dirs:YES multi:NO];
    if (p.count) self.outField.stringValue = p[0];
}

- (void)run:(BOOL)decrypt {
    if (self.busy) return;
    if (self.files->empty()) { [self setStatus:@"Add at least one file first." error:YES]; return; }
    Strategy s = [self strategy];
    Credentials c;
    c.password = STD(self.pwd.stringValue);
    c.password2 = STD(self.pwd2.stringValue);
    c.keyBytes = *self.key; // always passed: SEP2 files are detected on decrypt whatever is selected
    c.sep2Suite = guiSep2SuiteForIndex((int)self.combo.indexOfSelectedItem);
    try { validateCredentials(s, c); } catch (const std::exception& e) { [self setStatus:NS(e.what()) error:YES]; return; }
    std::string out = STD(self.outField.stringValue);
    std::vector<std::string> files = *self.files;
    self.busy = YES;
    self.btnEnc.enabled = NO; self.btnDec.enabled = NO;
    self.progress.hidden = NO; self.progress.doubleValue = 0;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        auto r = guicore::runJob(files, decrypt, s, c, out, [self](int d, int t) {
            dispatch_async(dispatch_get_main_queue(), ^{ self.progress.doubleValue = t ? 100.0 * d / t : 0; });
        });
        dispatch_async(dispatch_get_main_queue(), ^{
            self.progress.hidden = YES; self.btnEnc.enabled = YES; self.btnDec.enabled = YES; self.busy = NO;
            NSString* m = [NSString stringWithFormat:@"Done: %d succeeded", r.ok];
            if (r.failed) m = [m stringByAppendingFormat:@", %d failed (%@)", r.failed, NS(r.lastError)];
            [self setStatus:m error:r.failed > 0];
        });
    });
}
- (void)encrypt:(id)s { [self run:NO]; }
- (void)decrypt:(id)s { [self run:YES]; }

- (void)application:(NSApplication*)app openFiles:(NSArray<NSString*>*)names {
    for (NSString* n in names) [self addPath:n];
    [self refresh];
}

// ---- UI construction ----
- (NSButton*)button:(NSString*)t action:(SEL)a color:(NSColor*)col fill:(NSColor*)fill {
    NSButton* b = [NSButton buttonWithTitle:t target:self action:a];
    b.bezelStyle = NSBezelStyleRounded;
    b.attributedTitle = [[NSAttributedString alloc] initWithString:t attributes:@{ NSForegroundColorAttributeName: col }];
    if (fill) { b.bezelColor = fill; }
    return b;
}

- (NSStackView*)row:(NSArray*)views {
    NSStackView* s = [NSStackView stackViewWithViews:views];
    s.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    s.spacing = 8;
    s.alignment = NSLayoutAttributeCenterY;
    return s;
}
- (NSStackView*)col:(NSArray*)views spacing:(CGFloat)sp {
    NSStackView* s = [NSStackView stackViewWithViews:views];
    s.orientation = NSUserInterfaceLayoutOrientationVertical;
    s.spacing = sp;
    s.alignment = NSLayoutAttributeLeading;
    return s;
}
- (NSView*)card:(NSArray*)views {
    CardView* c = [[CardView alloc] init];
    NSStackView* s = [self col:views spacing:8];
    s.translatesAutoresizingMaskIntoConstraints = NO;
    [c addSubview:s];
    [NSLayoutConstraint activateConstraints:@[
        [s.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:16],
        [s.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-16],
        [s.topAnchor constraintEqualToAnchor:c.topAnchor constant:14],
        [s.bottomAnchor constraintEqualToAnchor:c.bottomAnchor constant:-14],
    ]];
    return c;
}
- (NSStackView*)labeled:(NSString*)t view:(NSView*)v {
    NSStackView* s = [self col:@[ label(t, 11, C(160, 172, 196), NO), v ] spacing:4];
    s.alignment = NSLayoutAttributeWidth;
    return s;
}

- (void)build {
    NSColor *text1 = C(232, 237, 248), *cyan = C(130, 224, 255);
    self.win = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 780, 700)
                                           styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable
                                             backing:NSBackingStoreBuffered defer:NO];
    self.win.title = @"SEP Encryptor";
    self.win.appearance = [NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
    GradientView* bg = [[GradientView alloc] init];
    self.win.contentView = bg;

    // header
    NSImageView* logo = [NSImageView imageViewWithImage:NSApp.applicationIconImage];
    [logo.widthAnchor constraintEqualToConstant:40].active = YES;
    [logo.heightAnchor constraintEqualToConstant:40].active = YES;
    NSStackView* titles = [self col:@[ label(@"SEP Encryptor", 20, text1, YES),
                                       label(@"SEP1 + AES-256-GCM  |  compatible with the web app", 11, C(110, 118, 136), NO) ] spacing:0];
    NSStackView* header = [self row:@[ logo, titles ]];
    header.spacing = 12;

    // files card
    self.countLbl = label(@"No files selected", 11, C(160, 172, 196), NO);
    self.table = [[NSTableView alloc] init];
    for (NSArray* c in @[ @[ @"name", @"Name", @220 ], @[ @"loc", @"Location", @300 ], @[ @"size", @"Size", @80 ] ]) {
        NSTableColumn* col = [[NSTableColumn alloc] initWithIdentifier:c[0]];
        col.title = c[1]; col.width = [c[2] doubleValue];
        [self.table addTableColumn:col];
    }
    self.table.dataSource = self;
    self.table.allowsMultipleSelection = YES;
    NSScrollView* sv = [[NSScrollView alloc] init];
    sv.documentView = self.table; sv.hasVerticalScroller = YES; sv.borderType = NSLineBorder;
    [sv.heightAnchor constraintEqualToConstant:150].active = YES;
    NSView* spacer = [[NSView alloc] init];
    NSStackView* filesTop = [self row:@[ label(@"Files", 13, text1, YES), spacer,
        [self button:@"Add Files..." action:@selector(addFiles:) color:cyan fill:nil],
        [self button:@"Add Folder..." action:@selector(addFolder:) color:cyan fill:nil],
        [self button:@"Remove" action:@selector(removeSel:) color:text1 fill:nil],
        [self button:@"Clear" action:@selector(clearAll:) color:C(255, 140, 150) fill:nil] ]];
    filesTop.distribution = NSStackViewDistributionFill;
    [spacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
    NSView* filesCard = [self card:@[ filesTop, sv, self.countLbl ]];
    for (NSView* v in @[ filesTop, sv ]) [v.widthAnchor constraintEqualToConstant:716].active = YES;

    // encryption card
    self.combo = [[NSPopUpButton alloc] init];
    [self.combo addItemsWithTitles:@[ @"Double Layer: SEP + AES (Key + Password)", @"Double Layer: SEP + AES (Password Only)",
                                       @"SEP Only (Key File)", @"SEP Only (Password)", @"AES-256-GCM Only (Password)",
                                       @"SEP2 Strong: ChaCha20-Poly1305", @"SEP2 Strong: HMAC-SHA256 CTR", @"SEP2 Strong: AES-256-GCM" ]];
    [self.combo selectItemAtIndex:kGuiSep2FirstIndex];
    self.combo.target = self; self.combo.action = @selector(comboChanged:);
    self.radioSame = [NSButton radioButtonWithTitle:@"Same password for both layers" target:self action:@selector(radioPicked:)];
    self.radioDiff = [NSButton radioButtonWithTitle:@"Different password per layer" target:self action:@selector(radioPicked:)];
    self.radioSame.state = NSControlStateValueOn;
    self.radiosRow = [self row:@[ self.radioSame, self.radioDiff ]];
    self.keyStatus = label(@"No key loaded", 11, C(160, 172, 196), NO);
    self.keyRow = [self labeled:@"Key file (.sep)" view:[self row:@[
        [self button:@"Load Key..." action:@selector(loadKey:) color:cyan fill:nil],
        [self button:@"Generate Key..." action:@selector(genKey:) color:cyan fill:nil], self.keyStatus ]]];
    self.pwd = [[NSSecureTextField alloc] init];
    self.pwd2 = [[NSSecureTextField alloc] init];
    self.pwdRow = [self labeled:@"Password" view:self.pwd];
    self.pwd2Row = [self labeled:@"AES layer password" view:self.pwd2];
    NSView* encCard = [self card:@[ label(@"Encryption", 13, text1, YES), [self labeled:@"Strategy" view:self.combo],
                                     self.radiosRow, self.keyRow, self.pwdRow, self.pwd2Row ]];

    // output card
    self.outField = [[NSTextField alloc] init];
    self.outField.placeholderString = @"alongside the source files";
    NSStackView* outRow = [self row:@[ self.outField, [self button:@"Browse..." action:@selector(browseOut:) color:cyan fill:nil] ]];
    outRow.distribution = NSStackViewDistributionFill;
    [self.outField setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
    NSView* outCard = [self card:@[ label(@"Output", 13, text1, YES), [self labeled:@"Output folder (blank = alongside source)" view:outRow] ]];

    // actions
    self.btnEnc = [self button:@"Encrypt" action:@selector(encrypt:) color:[NSColor blackColor] fill:C(0, 200, 255)];
    self.btnDec = [self button:@"Decrypt" action:@selector(decrypt:) color:cyan fill:nil];
    NSStackView* actions = [self row:@[ self.btnEnc, self.btnDec ]];
    actions.distribution = NSStackViewDistributionFillEqually;
    self.progress = [[NSProgressIndicator alloc] init];
    self.progress.style = NSProgressIndicatorStyleBar; self.progress.indeterminate = NO; self.progress.hidden = YES;
    self.status = label(@"", 12, C(0, 255, 136), NO);

    NSStackView* root = [self col:@[ header, filesCard, encCard, outCard, actions, self.progress, self.status ] spacing:12];
    root.translatesAutoresizingMaskIntoConstraints = NO;
    root.alignment = NSLayoutAttributeWidth;
    [bg addSubview:root];
    [NSLayoutConstraint activateConstraints:@[
        [root.leadingAnchor constraintEqualToAnchor:bg.leadingAnchor constant:16],
        [root.trailingAnchor constraintEqualToAnchor:bg.trailingAnchor constant:-16],
        [root.topAnchor constraintEqualToAnchor:bg.topAnchor constant:16],
        [root.bottomAnchor constraintEqualToAnchor:bg.bottomAnchor constant:-16],
        [bg.widthAnchor constraintEqualToConstant:780],
    ]];
    [self updateCred];
    [self.win center];
    [self.win makeKeyAndOrderFront:nil];
}

- (void)applicationDidFinishLaunching:(NSNotification*)n { [self build]; [NSApp activateIgnoringOtherApps:YES]; }
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication*)a { return YES; }
@end

int main(int argc, char** argv) {
    @autoreleasepool {
        NSApplication* app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        Controller* c = [[Controller alloc] init];
        app.delegate = c;
        for (int i = 1; i < argc; i++) if (argv[i][0] != '-') [c addPath:NS(argv[i])];
        [app run];
    }
    return 0;
}
