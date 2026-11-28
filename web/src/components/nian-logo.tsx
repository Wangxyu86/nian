// 「念」的品牌标志 —— 圆角方底，一道留了缺口的环，中央一个「念」字。
// 用 SVG 而不是 PNG：任何尺寸都清晰，也不必为明暗两套主题各备一份。
// 环上的缺口不是装饰：授权范围有边界，而且随时可以被停下。
export function NianLogo({ className }: { className?: string }) {
  return (
    // eslint-disable-next-line @next/next/no-img-element
    <img src="/logo.svg" alt="念" className={className} />
  );
}
