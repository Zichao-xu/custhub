#import <UIKit/UIKit.h>
#import <PhotosUI/PhotosUI.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <ImageIO/ImageIO.h>
#include "Node.h"

static NSString *selection;

int photo_authorized(int add)
{
    @autoreleasepool {
        if (!add) return [NSFileManager.defaultManager fileExistsAtPath:selection];
        return [PHPhotoLibrary authorizationStatusForAccessLevel:PHAccessLevelAddOnly] == PHAuthorizationStatusAuthorized;
    }
}

int photo_transfer(int add, const char *path, char *why, size_t cap)
{
    @autoreleasepool {
        if (!node_sharing(add ? PHOTO_ADD : PHOTO_READ) || !photo_authorized(add)) {
            snprintf(why, cap, "photo permission revoked"); return 0;
        }
        NSURL *url = [NSURL fileURLWithPath:@(path)];
        if (!add) {
            // Export only the snapshot explicitly shared with the system picker.
            if ([NSFileManager.defaultManager copyItemAtPath:selection toPath:url.path error:nil]) return 1;
            snprintf(why, cap, "selected photo unavailable"); return 0;
        }
        CGImageSourceRef source = CGImageSourceCreateWithURL((__bridge CFURLRef)url, NULL);
        NSString *type = source ? [(__bridge NSString *)CGImageSourceGetType(source) copy] : nil;
        UTType *image = type ? [UTType typeWithIdentifier:type] : nil;
        BOOL valid = source && CGImageSourceGetCount(source) > 0 && [image conformsToType:UTTypeImage];
        if (source) CFRelease(source);
        if (!valid || !image.preferredFilenameExtension) { snprintf(why, cap, "unsupported image"); return 0; }
        // PhotoKit rejects an extensionless file URL even with a supplied
        // resource type. Map the staged bytes without copying the entire file.
        NSData *bytes = [NSData dataWithContentsOfURL:url options:NSDataReadingMappedAlways error:nil];
        if (!bytes) { snprintf(why, cap, "cannot read photo"); return 0; }
        __block BOOL submitted = NO;
        BOOL saved = [PHPhotoLibrary.sharedPhotoLibrary performChangesAndWait:^{
            if (!node_sharing(PHOTO_ADD) || !photo_authorized(1)) return;
            PHAssetCreationRequest *request = [PHAssetCreationRequest creationRequestForAsset];
            // Staging uses an opaque task key without an extension. Pass the
            // validated image type explicitly, never a caller-supplied suffix.
            PHAssetResourceCreationOptions *options = [PHAssetResourceCreationOptions new];
            options.uniformTypeIdentifier = type;
            options.originalFilename = [@"CustHub" stringByAppendingPathExtension:image.preferredFilenameExtension];
            [request addResourceWithType:PHAssetResourceTypePhoto data:bytes options:options];
            submitted = YES;
        } error:nil];
        if (!saved || !submitted) {
            snprintf(why, cap, "photo import declined"); return 0;
        }
        return 1;
    }
}

@interface NodeController : UITableViewController <UIDocumentPickerDelegate, PHPickerViewControllerDelegate>
@end

@implementation NodeController {
    NSString *_code, *_name;
    node_state_t _state;
    BOOL _loadingPhoto;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.title = @"CustHub";
    self.navigationController.navigationBar.prefersLargeTitles = YES;
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 68;
    self.tableView.accessibilityIdentifier = @"node";
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *nodeDir = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/CustHub"];
    selection = [nodeDir stringByAppendingPathComponent:@"selection"];
    NSString *inbox = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Transfers"];
    NSDictionary *protection = @{ NSFileProtectionKey:NSFileProtectionComplete };
    char code[8], name[32];
    BOOL available = [fm createDirectoryAtPath:nodeDir withIntermediateDirectories:YES attributes:protection error:nil]
        && [fm createDirectoryAtPath:inbox withIntermediateDirectories:YES attributes:protection error:nil]
        && [[NSURL fileURLWithPath:nodeDir] setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:nil]
        && node_prepare(nodeDir.fileSystemRepresentation, inbox.fileSystemRepresentation, code);
    if (!available) { _state = FAILED; return; }
    [fm removeItemAtPath:selection error:nil];
    _code = @(code);
    _state = node_state(name);
    if (_state != NO_NETWORK) [self startNode];
}

- (void)startNode
{
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ node_start(); });
    __weak NodeController *weak = self;
    [NSTimer scheduledTimerWithTimeInterval:1 repeats:YES block:^(NSTimer *t) {
        if (weak) [weak refresh]; else [t invalidate];
    }];
    [self refresh];
}

- (void)refresh
{
    char name[32]; node_state_t state = node_state(name);
    if (state != _state || ![_name isEqualToString:@(name)]) {
        _name = @(name); _state = state;
        [self.tableView reloadData];
    }
    UIDevice *device = UIDevice.currentDevice;
    device.batteryMonitoringEnabled = node_sharing(DEVICE_INFO);
    node_battery(device.batteryLevel < 0 ? -1 : (int)(device.batteryLevel * 100 + 0.5f));
    if (node_sharing(PHOTO_ADD) && !photo_authorized(1)) {
        node_share(PHOTO_ADD, 0);
        [self.tableView reloadData];
    }
}

- (void)alert:(NSString *)title message:(NSString *)text
{
    UIAlertController *a = [UIAlertController alertControllerWithTitle:title message:text preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", nil) style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:a animated:YES completion:nil];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView
{
    return _state == NO_NETWORK || _state == FAILED ? 1 : 4;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
    return section == 0 ? 1 : 2;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
    return @[NSLocalizedString(@"This device", nil), NSLocalizedString(@"Files", nil), NSLocalizedString(@"Photos", nil), NSLocalizedString(@"Device services", nil)][section];
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
    switch (section) {
        case 0:
            if (_state == FAILED) return NSLocalizedString(@"Unlock your device, check available storage and reopen the app.", nil);
            if (_state == NO_NETWORK) return NSLocalizedString(@"Request an enrollment file from your administrator. Import only a file you trust.", nil);
            if (_state == AWAITING_APPROVAL) return NSLocalizedString(@"Tap to copy your join code and share it with your administrator. Keep this app open.", nil);
            return NSLocalizedString(@"Tasks run in the foreground. Turn on sharing before requesting a pass. Turning it off or quitting the app invalidates existing access.", nil);
        case 1: return NSLocalizedString(@"Only the Transfers folder in CustHub is shared. Manage read and write access separately.", nil);
        case 2: return NSLocalizedString(@"Share a copy of one photo. Allowing additions does not give access to your library.", nil);
        default: return NSLocalizedString(@"Return the digest of one file. Requires read access to the Transfers folder.", nil);
    }
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)ip
{
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    UIListContentConfiguration *c = [UIListContentConfiguration subtitleCellConfiguration];
    c.imageProperties.tintColor = self.view.tintColor;
    if (!ip.section) {
        NSString *icon;
        if (_state == NO_NETWORK) {
            c.text = NSLocalizedString(@"Import enrollment file", nil); c.secondaryText = NSLocalizedString(@"Choose custhub3.seed in Files", nil);
            icon = @"doc.badge.plus"; cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        } else if (_state == AWAITING_APPROVAL) {
            c.text = _code; c.textProperties.font = [UIFont monospacedSystemFontOfSize:24 weight:UIFontWeightMedium];
            c.secondaryText = NSLocalizedString(@"Waiting for approval", nil); icon = @"doc.on.doc";
        } else if (_state == FAILED) {
            c.text = NSLocalizedString(@"Unable to start this device", nil); icon = @"exclamationmark.triangle";
        } else {
            c.text = _name; c.secondaryText = _state == CONNECTED ? NSLocalizedString(@"Connected", nil) : NSLocalizedString(@"Connecting", nil);
            icon = @"iphone.gen3.radiowaves.left.and.right";
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
        }
        c.image = [UIImage systemImageNamed:icon];
    } else {
        NSInteger item = (ip.section - 1) * 2 + ip.row;
        c.text = @[NSLocalizedString(@"Read files", nil), NSLocalizedString(@"Write files", nil),
                   NSLocalizedString(@"Share one photo", nil), NSLocalizedString(@"Add photos", nil),
                   NSLocalizedString(@"Battery and free space", nil), NSLocalizedString(@"Verify a file", nil)][item];
        c.image = [UIImage systemImageNamed:@[@"folder", @"tray.and.arrow.down", @"photo", @"photo.badge.plus", @"battery.75", @"checkmark.seal"][item]];
        UISwitch *sw = [UISwitch new]; sw.tag = item;
        sw.accessibilityLabel = c.text;
        sw.onTintColor = self.view.tintColor;
        sw.on = node_sharing((int)item);
        sw.enabled = item != PHOTO_READ || !_loadingPhoto;
        [sw addTarget:self action:@selector(change:) forControlEvents:UIControlEventValueChanged];
        cell.accessoryView = sw;
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
    }
    cell.contentConfiguration = c;
    return cell;
}

- (void)change:(UISwitch *)sw
{
    int item = (int)sw.tag;
    if (sw.on && item == PHOTO_READ) {
        sw.on = NO;
        PHPickerConfiguration *config = [[PHPickerConfiguration alloc] init];
        config.filter = PHPickerFilter.imagesFilter;
        config.selectionLimit = 1;
        PHPickerViewController *picker = [[PHPickerViewController alloc] initWithConfiguration:config];
        picker.delegate = self;
        [self presentViewController:picker animated:YES completion:nil]; return;
    }
    if (sw.on && item == PHOTO_ADD) {
        sw.on = NO; sw.enabled = NO;
        [PHPhotoLibrary requestAuthorizationForAccessLevel:PHAccessLevelAddOnly handler:^(PHAuthorizationStatus status) {
            dispatch_async(dispatch_get_main_queue(), ^{
                BOOL ok = status == PHAuthorizationStatusAuthorized;
                node_share(PHOTO_ADD, ok);
                sw.on = ok; sw.enabled = YES;
                [self.tableView reloadData];
                if (!ok) [self alert:NSLocalizedString(@"Photo additions denied", nil) message:NSLocalizedString(@"To allow new photos, grant CustHub permission in Settings.", nil)];
            });
        }];
        return;
    }
    if (sw.on && item == CHECKSUM && !node_sharing(INBOX_READ)) {
        sw.on = NO;
        [self alert:NSLocalizedString(@"Read access required", nil) message:NSLocalizedString(@"Allow file reading first.", nil)]; return;
    }
    node_share(item, sw.on);
    if (!sw.on && item == PHOTO_READ) [NSFileManager.defaultManager removeItemAtPath:selection error:nil];
    if (!sw.on && item == INBOX_READ) node_share(CHECKSUM, 0);
    [self refresh];
    [self.tableView reloadData];
}

- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)ip
{
    [tv deselectRowAtIndexPath:ip animated:YES];
    if (ip.section) return;
    if (_state == AWAITING_APPROVAL) {
        UIPasteboard.generalPasteboard.string = _code;
        [self alert:NSLocalizedString(@"Join code copied", nil) message:NSLocalizedString(@"Share it with your administrator for approval.", nil)];
    } else if (_state == NO_NETWORK) {
        UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeData]];
        picker.delegate = self;
        [self presentViewController:picker animated:YES completion:nil];
    }
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls
{
    NSURL *url = urls.firstObject;
    BOOL scoped = [url startAccessingSecurityScopedResource];
    int ok = url.isFileURL && node_enroll(url.fileSystemRepresentation);
    if (scoped) [url stopAccessingSecurityScopedResource];
    if (ok) [self startNode];
    else [self alert:NSLocalizedString(@"Could not import enrollment file", nil) message:NSLocalizedString(@"Ask your administrator for a signed, complete file with an entry address.", nil)];
}

- (void)picker:(PHPickerViewController *)picker didFinishPicking:(NSArray<PHPickerResult *> *)results
{
    [picker dismissViewControllerAnimated:YES completion:nil];
    NSItemProvider *provider = results.firstObject.itemProvider;
    if (!provider) return;
    _loadingPhoto = YES;
    [self.tableView reloadData];
    [provider loadFileRepresentationForTypeIdentifier:UTTypeImage.identifier completionHandler:^(NSURL *url, NSError *error) {
        BOOL ok = url && [NSFileManager.defaultManager copyItemAtPath:url.path toPath:selection error:nil];
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_loadingPhoto = NO;
            if (!ok) [self alert:NSLocalizedString(@"Could not access the photo", nil) message:NSLocalizedString(@"Check free space and make sure the photo is downloaded, then try again.", nil)];
            else node_share(PHOTO_READ, 1);
            [self.tableView reloadData];
        });
    }];
}
@end

@interface NodeScene : UIResponder <UIWindowSceneDelegate>
@property(nonatomic,strong) UIWindow *window;
@end
@implementation NodeScene
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options
{
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.tintColor = [UIColor colorWithDynamicProvider:^UIColor *(UITraitCollection *traits) {
        return traits.userInterfaceStyle == UIUserInterfaceStyleDark ?
            [UIColor colorWithRed:0.26 green:0.85 blue:0.72 alpha:1] :
            [UIColor colorWithRed:0.02 green:0.45 blue:0.38 alpha:1];
    }];
    // iOS can discard a background scene without terminating its process.
    // Reattach the single node instead of starting a second worker.
    static UINavigationController *root;
    if (!root) root = [[UINavigationController alloc] initWithRootViewController:
        [[NodeController alloc] initWithStyle:UITableViewStyleInsetGrouped]];
    self.window.rootViewController = root;
    [self.window makeKeyAndVisible];
}
- (void)sceneDidBecomeActive:(UIScene *)scene { node_foreground(1); }
- (void)sceneDidEnterBackground:(UIScene *)scene { node_foreground(0); }
@end

@interface NodeApp : UIResponder <UIApplicationDelegate>
@end
@implementation NodeApp
@end

int main(int argc, char **argv)
{
    @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass(NodeApp.class)); }
}
