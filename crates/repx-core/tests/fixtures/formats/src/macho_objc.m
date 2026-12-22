// An Objective-C program with classes, a protocol, a category and
// selectors, for repX's Mach-O structure tests.
#import <Foundation/Foundation.h>

@protocol RXGreeter <NSObject>
- (NSString *)greet:(NSString *)name;
@optional
- (void)wave;
@end

@interface RXAnimal : NSObject <RXGreeter>
@property (nonatomic, copy) NSString *name;
@property (nonatomic) int legs;
+ (instancetype)animalNamed:(NSString *)name;
- (NSString *)greet:(NSString *)who;
@end

@implementation RXAnimal
+ (instancetype)animalNamed:(NSString *)name {
  RXAnimal *a = [self new];
  a.name = name;
  return a;
}
- (NSString *)greet:(NSString *)who { return [NSString stringWithFormat:@"%@ greets %@", self.name, who]; }
@end

@interface RXDog : RXAnimal
- (void)bark;
@end

@implementation RXDog
- (void)bark { NSLog(@"%@: woof", self.name); }
@end

@interface RXAnimal (Tricks)
- (void)rollOver;
@end

@implementation RXAnimal (Tricks)
- (void)rollOver { self.legs = 4; }
@end

int rx_exported_counter = 3;
int rx_exported_function(int x) { return x * rx_exported_counter; }

int main(int argc, char **argv) {
  @autoreleasepool {
    RXDog *d = (RXDog *)[RXDog animalNamed:@"Rex"];
    [d bark];
    [d rollOver];
    NSLog(@"%@", [d greet:@"repX"]);
    if ([d respondsToSelector:@selector(wave)]) [d performSelector:@selector(wave)];
  }
  return rx_exported_function(argc);
}
