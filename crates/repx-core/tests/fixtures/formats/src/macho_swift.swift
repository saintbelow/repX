// Swift types of each kind, for __swift5_types.
public protocol Shape { func area() -> Double }
public struct Square: Shape {
  public var side: Double
  public func area() -> Double { side * side }
}
public final class Circle: Shape {
  public let radius: Double
  public init(radius: Double) { self.radius = radius }
  public func area() -> Double { 3.14159 * radius * radius }
}
public enum Kind { case square, circle, other(String) }
let shapes: [any Shape] = [Square(side: 2), Circle(radius: 1)]
print(shapes.map { $0.area() }.reduce(0, +), Kind.other("x"))
