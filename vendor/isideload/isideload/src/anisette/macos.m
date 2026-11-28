#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <sys/sysctl.h>
#import <stdlib.h>
#import <string.h>

@interface NSObject (WatchBridgeLocalAnisette)
+ (id)retrieveOTPHeadersForDSID:(NSString *)environment;
+ (id)machineUDID;
+ (id)machineSerialNumber;
@end

static NSString *NonemptyString(id value) {
    return [value isKindOfClass:NSString.class] && [value length] != 0 ? value : nil;
}

static NSString *ConsistentHeader(NSDictionary *headers, NSString *current, NSString *legacy) {
    NSString *a = NonemptyString(headers[current]);
    NSString *b = NonemptyString(headers[legacy]);
    return (a && b && ![a isEqualToString:b]) ? nil : a ?: b;
}

static BOOL ReturnsObject(Class cls, SEL selector, unsigned int argumentCount) {
    Method method = cls ? class_getClassMethod(cls, selector) : NULL;
    if (!method || method_getNumberOfArguments(method) != argumentCount) return NO;
    char type[4] = {0};
    method_getReturnType(method, type, sizeof(type));
    if (type[0] != '@') return NO;
    if (argumentCount == 3) {
        method_getArgumentType(method, 2, type, sizeof(type));
        return type[0] == '@';
    }
    return YES;
}

static int EncodeJSON(NSDictionary *values, unsigned char **bytes, size_t *length) {
    NSData *payload = [NSJSONSerialization dataWithJSONObject:values options:0 error:NULL];
    if (!payload || payload.length == 0 || payload.length > 16384) return 2;
    unsigned char *result = malloc(payload.length);
    if (!result) return 2;
    memcpy(result, payload.bytes, payload.length);
    *bytes = result;
    *length = payload.length;
    return 0;
}

static NSString *SystemString(const char *name) {
    char value[128] = {0};
    size_t size = sizeof(value);
    if (sysctlbyname(name, value, &size, NULL, 0) != 0 || size < 2 || size > sizeof(value)) return nil;
    return [[NSString alloc] initWithBytes:value length:size - 1 encoding:NSASCIIStringEncoding];
}

int wb_apple_client_identity(unsigned char **bytes, size_t *length) {
    @autoreleasepool {
        NSString *model = SystemString("hw.model");
        NSString *build = SystemString("kern.osversion");
        if (!model || !build) return 1;
        NSOperatingSystemVersion version = NSProcessInfo.processInfo.operatingSystemVersion;
        NSString *info = [NSString stringWithFormat:
            @"<%@> <Mac OS X;%ld.%ld.%ld;%@> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            model, (long)version.majorVersion, (long)version.minorVersion,
            (long)version.patchVersion, build];
        return EncodeJSON(@{@"client_info": info, @"user_agent": @"akd/1.0"}, bytes, length);
    }
}

int wb_apple_local_headers(unsigned char **bytes, size_t *length) {
    @autoreleasepool {
        @try {
            NSBundle *bundle = [NSBundle bundleWithPath:@"/System/Library/PrivateFrameworks/AOSKit.framework"];
            if (![bundle loadAndReturnError:NULL]) return 1;
            Class utilities = NSClassFromString(@"AOSUtilities");
            if (!ReturnsObject(utilities, @selector(retrieveOTPHeadersForDSID:), 3) ||
                !ReturnsObject(utilities, @selector(machineUDID), 2)) return 1;
            // This system operation asks for device headers for production.
            // No Apple Account name, password, or verification code is passed.
            id result = [utilities retrieveOTPHeadersForDSID:@"-2"];
            if (![result isKindOfClass:NSDictionary.class]) return 1;
            NSDictionary *headers = result;
            NSString *machine = ConsistentHeader(headers, @"X-Apple-I-MD-M", @"X-Apple-MD-M");
            NSString *otp = ConsistentHeader(headers, @"X-Apple-I-MD", @"X-Apple-MD");
            NSString *device = NonemptyString([utilities machineUDID]);
            if (!machine || !otp || !device) return 1;
            NSMutableDictionary *values = [@{@"machine": machine, @"otp": otp, @"device": device}
                mutableCopy];
            if (ReturnsObject(utilities, @selector(machineSerialNumber), 2)) {
                values[@"serial"] = NonemptyString([utilities machineSerialNumber]);
            }
            values[@"routing"] = ConsistentHeader(headers, @"X-Apple-I-MD-RINFO", @"X-Apple-MD-RINFO");
            return EncodeJSON(values, bytes, length);
        } @catch (NSException *exception) {
            (void)exception;
            return 1;
        }
    }
}

void wb_release_apple_bytes(unsigned char *bytes, size_t length) {
    if (bytes) {
        volatile unsigned char *p = bytes;
        for (size_t i = 0; i < length; ++i) p[i] = 0;
        free(bytes);
    }
}
