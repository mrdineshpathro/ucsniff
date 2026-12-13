#ifndef SKINWORKER_H
#define SKINWORKER_H

#include "includes_juce.h"

class SkinWorker : public Component 
{
public:
	SkinWorker();
	~SkinWorker();

	void setBackground(Graphics& g);
	void setSkinBackgroundCC(int r);

private:
	int SkinBackgroundCC;

};
#endif
