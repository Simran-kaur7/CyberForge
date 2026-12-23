// A static contour drawing on the sign-in screen. Redraw only on resize.
const canvas = document.querySelector('.gate canvas');
const ctx = canvas.getContext('2d');
const bump = x => Math.exp(-x*x);
function draw() {
  const {width:w, height:h} = canvas.getBoundingClientRect();
  if (!w || !h) return;
  const dpr = Math.min(2,window.devicePixelRatio);
  canvas.width = w*dpr;
  canvas.height = h*dpr;
  ctx.scale(dpr,dpr);
  const point = (x,z) => {
    const u = x/w;
    const peak = .29*bump((u-.08-.15*z)/.16)*bump((z-.3)/.42)
      + .39*bump((u-.96+.17*z)/.20)*bump((z-.45)/.4);
    const y = .60 + .48*z - peak + .046*Math.sin(u*15 - z*6) + .045*Math.cos(u*8+z*6);
    return y*h;
  };
  const step = Math.max(7,w/185);
  for (let i=0; i<105; i++) {
    const z = i/104;
    const light = .93*bump((z-.32)/.23) + .22;
    ctx.beginPath();
    ctx.moveTo(-1,h);
    for (let x=0; x<=w+step; x+=step) ctx.lineTo(x,point(x,z));
    ctx.lineTo(w+step,h);
    ctx.fillStyle = '#111214';
    ctx.fill();
    ctx.lineWidth = .8;
    ctx.strokeStyle = 'rgba(240,120,56,' + light*.58 + ')';
    ctx.stroke();
    for (let x=0; x<w; x+=step) {
      ctx.beginPath();
      ctx.moveTo(x,point(x,z));
      ctx.lineTo(x,point(x,z+1/104));
      ctx.strokeStyle = 'rgba(240,120,56,' + light*.24 + ')';
      ctx.stroke();
      if ((i + Math.floor(x/step)*17)%49 === 0) {
        ctx.fillStyle = 'rgba(255,168,102,' + light*.88 + ')';
        ctx.fillRect(x-1,point(x,z)-1,2,2);
      }
    }
  }
}
const observer = new ResizeObserver(draw);
export function paint() {observer.observe(canvas);}
